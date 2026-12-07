//! Domain-separated git-porter forwarder-key wrapping.
//!
//! Metadata is public. The encrypted bundle stays stable between key creations;
//! fresh session approval is separate from its reusable unlock derivation.

use crate::{Result, runtime::ssh_wire::take};
use bech32::{Bech32, Checksum, Hrp, primitives::decode::CheckedHrpstring};
use hkdf::Hkdf;
use rand::{TryRng, rngs::SysRng};
use sha2::{Digest, Sha256, Sha512};
use signature::{RandomizedSigner, SignatureEncoding, Signer, Verifier};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey, Signature};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub fn os_rng() -> ssh_key::rand_core::UnwrapErr<SysRng> {
    ssh_key::rand_core::UnwrapErr(SysRng)
}

const IDENTITY_HRP: &str = "git-porter-";
pub const MAX_KEY_SIZE: usize = 1024 * 1024;
const MAX_CIPHERTEXT_SIZE: usize = MAX_KEY_SIZE + 8192;
const MAX_BUNDLE_SIZE: usize = MAX_CIPHERTEXT_SIZE + 512;
pub const MAX_TOKEN_SIZE: usize = 12 * 1024;
const BUNDLE_HEADER: &[u8] = b"git-porter wrapped-key v3\n";
pub const MIN_USER_RSA_BITS: usize = 4096;
pub const MIN_HOST_RSA_BITS: usize = 3072;
pub const MAX_RSA_BITS: usize = 4096;
const SSH_AGENT_RSA_SHA2_512: u32 = 4;
const MAX_RSA_EXPONENT: u64 = (1 << 33) - 1;

/// Bech32 checksum without the 1023-character length cap, matching age's encoding
/// for post-quantum recipients and wrapping tokens.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Bech32Long {}
impl Checksum for Bech32Long {
    type MidstateRepr = u32;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = Bech32::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = Bech32::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = Bech32::TARGET_RESIDUE;
}

pub enum WrappingIdentity {
    Pq(age::pq::Identity),
    LegacyX25519(age::x25519::Identity),
}

impl WrappingIdentity {
    pub fn into_pq_recipient(self) -> Result<age::pq::Recipient> {
        match self {
            Self::Pq(identity) => Ok(identity.to_public()),
            Self::LegacyX25519(_) => {
                Err("legacy X25519 identity cannot create new wrapped bundles".into())
            }
        }
    }
}

#[derive(Clone)]
pub struct Metadata {
    version: u8,
    fingerprint: [u8; 32],
    salt: [u8; 16],
}

impl Metadata {
    pub fn generate(public: &PublicKey) -> Result<Self> {
        validate_user_public(public, "source key")?;
        let mut salt = [0; 16];
        SysRng.try_fill_bytes(&mut salt)?;
        Ok(Self {
            version: 3,
            fingerprint: fingerprint(public)?,
            salt,
        })
    }

    pub fn parse(input: &str) -> Result<Self> {
        let lines: Vec<_> = input
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        if lines.len() != 1 {
            return Err("expected one public wrapping identity".into());
        }
        let decoded = CheckedHrpstring::new::<Bech32>(lines[0])
            .map_err(|_| "invalid wrapping identity encoding or checksum")?;
        let payload: Vec<_> = decoded.byte_iter().collect();
        if decoded.hrp() != Hrp::parse(IDENTITY_HRP)?
            || payload.len() != 49
            || !matches!(payload[0], 1..=3)
        {
            return Err("unsupported wrapping identity format or version".into());
        }
        Ok(Self {
            version: payload[0],
            fingerprint: payload[1..33].try_into()?,
            salt: payload[33..49].try_into()?,
        })
    }

    pub fn encode(&self) -> Result<String> {
        let mut payload = vec![self.version];
        payload.extend(self.fingerprint);
        payload.extend(self.salt);
        Ok(bech32::encode_upper::<Bech32>(
            Hrp::parse(IDENTITY_HRP)?,
            &payload,
        )?)
    }

    pub fn current_version(&self) -> bool {
        self.version == 3
    }

    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn matches(&self, public: &PublicKey) -> Result<bool> {
        Ok(self.fingerprint == fingerprint(public)?)
    }

    pub fn challenge(&self, public: &PublicKey) -> Result<Vec<u8>> {
        if self.version == 3 {
            validate_user_public(public, "source key")?;
        } else {
            require_legacy_ed25519(public)?;
        }
        if !self.matches(public)? {
            return Err(format!(
                "source public key does not match wrapped metadata; expected {}",
                ssh_key::Fingerprint::Sha256(self.fingerprint)
            )
            .into());
        }
        let mut challenge = match self.version {
            3 => b"git-porter/v3/publication\0".as_slice(),
            2 => b"git-porter/v2/publication\0".as_slice(),
            _ => b"git-porter/v1/publication\0".as_slice(),
        }
        .to_vec();
        challenge.extend(self.salt);
        Ok(challenge)
    }

    // @ref LLP 0001#signing
    pub fn from_signature(
        &self,
        public: &PublicKey,
        signature: &Signature,
    ) -> Result<WrappingIdentity> {
        let challenge = self.challenge(public)?;
        if signature.algorithm() != expected_signature_algorithm(public)? {
            return Err("source agent returned an unsupported wrapping signature algorithm".into());
        }
        // Require canonical low-S for ECDSA P-384 unlock derivation so equivalent
        // (r, s) and (r, n-s) signatures cannot derive distinct wrapping identities.
        if signature.algorithm()
            == (Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            })
        {
            let ecdsa_sig = p384::ecdsa::Signature::try_from(signature)
                .map_err(|_| "invalid P-384 wrapping signature encoding")?;
            if ecdsa_sig.normalize_s() != ecdsa_sig {
                return Err("non-canonical high-S P-384 wrapping signature rejected".into());
            }
        }
        public
            .key_data()
            .verify(&challenge, signature)
            .map_err(|_| "source agent returned an invalid wrapping signature")?;
        // The agent library owns ordinary signature buffers. Memory wiping is
        // best effort; an extra zeroizing copy would not erase those originals.
        let mut info = match self.version {
            3 => b"git-porter/v3/publication/mlkem768x25519\0".as_slice(),
            2 => b"git-porter/v2/publication/x25519\0".as_slice(),
            _ => b"git-porter/v1/publication/x25519\0".as_slice(),
        }
        .to_vec();
        info.extend(self.fingerprint);
        let mut secret = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(&self.salt), signature.as_bytes())
            .expand(&info, secret.as_mut())
            .map_err(|_| "wrapping derivation failed")?;
        if self.version == 3 {
            let encoded = Zeroizing::new(bech32::encode_upper::<Bech32Long>(
                Hrp::parse("AGE-SECRET-KEY-PQ-")?,
                secret.as_ref(),
            )?);
            let identity = encoded
                .parse::<age::pq::Identity>()
                .map_err(|_| "cannot construct derived PQ age identity")?;
            Ok(WrappingIdentity::Pq(identity))
        } else {
            let encoded = Zeroizing::new(bech32::encode_upper::<Bech32>(
                Hrp::parse("AGE-SECRET-KEY-")?,
                secret.as_ref(),
            )?);
            let identity = encoded
                .parse::<age::x25519::Identity>()
                .map_err(|_| "cannot construct derived legacy age identity")?;
            Ok(WrappingIdentity::LegacyX25519(identity))
        }
    }
}

/// Decode an SSH-wire signature blob, rejecting any trailing bytes after the
/// `(algorithm, data)` fields (`ssh-key::Signature::try_from` ignores suffixes).
pub fn parse_signature_exact(wire: &[u8]) -> Result<Signature> {
    let mut fields = wire;
    let _algo = take(&mut fields)?;
    let _data = take(&mut fields)?;
    if !fields.is_empty() {
        return Err("trailing bytes in SSH signature blob".into());
    }
    Signature::try_from(wire).map_err(|e| e.to_string().into())
}

fn fingerprint(public: &PublicKey) -> Result<[u8; 32]> {
    Ok(Sha256::digest(public.to_bytes().map_err(|e| e.to_string())?).into())
}

fn require_legacy_ed25519(public: &PublicKey) -> Result<()> {
    if !matches!(public.key_data(), ssh_key::public::KeyData::Ed25519(_)) {
        return Err("legacy v1/v2 wrapping requires an Ed25519 source identity".into());
    }
    Ok(())
}

fn rsa_key_bits(rsa_pub: &ssh_key::public::RsaPublicKey) -> Result<usize> {
    let n_bytes = rsa_pub.n().as_bytes();
    let e_bytes = rsa_pub.e().as_bytes();
    if n_bytes.is_empty() || e_bytes.is_empty() || e_bytes.len() > 8 {
        return Err("invalid RSA public key parameters".into());
    }
    let mut e_buf = [0u8; 8];
    e_buf[8 - e_bytes.len()..].copy_from_slice(e_bytes);
    let e = u64::from_be_bytes(e_buf);
    if e < 65537 || e & 1 == 0 || e > MAX_RSA_EXPONENT {
        return Err(
            "RSA public exponent must be odd, at least 65537, and within supported bounds".into(),
        );
    }
    let bits = (n_bytes.len() - 1) * 8 + (8 - n_bytes[0].leading_zeros() as usize);
    let _ = rsa::PublicKey::try_from(rsa_pub).map_err(|_| "invalid RSA public key parameters")?;
    Ok(bits)
}

/// Validate a user-controlled SSH public key (authorizedKey, source, or forwarder):
/// RSA-4096, ECDSA P-384, or Ed25519. Rejects P-256, DSA, SK keys, and small/oversized RSA.
pub fn validate_user_public(public: &PublicKey, role: &str) -> Result<()> {
    validate_public_with_rsa_floor(public, role, MIN_USER_RSA_BITS)
}

/// Validate a forge SSH host key: RSA (3072..=4096 bits for GitHub), ECDSA P-384, or Ed25519.
pub fn validate_host_public(public: &PublicKey) -> Result<()> {
    validate_public_with_rsa_floor(public, "forge host key", MIN_HOST_RSA_BITS)
}

fn validate_public_with_rsa_floor(
    public: &PublicKey,
    role: &str,
    min_rsa_bits: usize,
) -> Result<()> {
    use ssh_key::public::{EcdsaPublicKey, KeyData};
    match public.key_data() {
        KeyData::Ed25519(_) => Ok(()),
        KeyData::Ecdsa(EcdsaPublicKey::NistP384(_)) => Ok(()),
        KeyData::Rsa(rsa_pub) => {
            let bits = rsa_key_bits(rsa_pub)?;
            if bits < min_rsa_bits || bits > MAX_RSA_BITS {
                return Err(format!(
                    "{role} RSA key must be between {min_rsa_bits} and {MAX_RSA_BITS} bits (got {bits})"
                )
                .into());
            }
            Ok(())
        }
        _ => Err(format!(
            "{role} requires an RSA ({min_rsa_bits}..={MAX_RSA_BITS}-bit), ECDSA P-384, or Ed25519 SSH key"
        )
        .into()),
    }
}

/// True when OpenSSH ssh-agent produces deterministic signatures for this key type.
/// ECDSA P-384 is randomized in ssh-agent and requires direct-file RFC 6979 unlocking.
pub fn supports_agent_derivation(public: &PublicKey) -> bool {
    matches!(
        public.key_data(),
        ssh_key::public::KeyData::Ed25519(_) | ssh_key::public::KeyData::Rsa(_)
    )
}

/// Canonical SSH signature algorithm required for a supported key (never SHA-1).
pub fn expected_signature_algorithm(public: &PublicKey) -> Result<Algorithm> {
    use ssh_key::public::{EcdsaPublicKey, KeyData};
    match public.key_data() {
        KeyData::Ed25519(_) => Ok(Algorithm::Ed25519),
        KeyData::Ecdsa(EcdsaPublicKey::NistP384(_)) => Ok(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        }),
        KeyData::Rsa(_) => Ok(Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        }),
        _ => Err("unsupported SSH key algorithm".into()),
    }
}

/// Required SSH-agent signing flags and wire algorithm name for a supported key (never SHA-1).
pub fn agent_sign_spec(public: &PublicKey) -> Result<(u32, &'static [u8])> {
    match expected_signature_algorithm(public)? {
        Algorithm::Ed25519 => Ok((0, b"ssh-ed25519")),
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        } => Ok((0, b"ecdsa-sha2-nistp384")),
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        } => Ok((SSH_AGENT_RSA_SHA2_512, b"rsa-sha2-512")),
        _ => Err("unsupported SSH key algorithm".into()),
    }
}

fn rsa_private_key(kp: &ssh_key::private::RsaKeypair) -> Result<rsa::PrivateKey> {
    let key = rsa::PrivateKey::try_from(kp).map_err(|_| "invalid RSA private key components")?;
    key.validate()
        .map_err(|_| "inconsistent RSA private key components")?;
    Ok(key)
}

/// Deterministic signing with an in-memory OpenSSH private key:
/// - Ed25519: standard deterministic Ed25519
/// - ECDSA P-384: canonical low-S RFC 6979 deterministic SHA-384
/// - RSA-4096: constant-time blinded PKCS#1 v1.5 SHA-512
pub fn sign_private_key(private: &PrivateKey, challenge: &[u8]) -> Result<Signature> {
    validate_user_public(private.public_key(), "signing key")?;
    use ssh_key::private::{EcdsaKeypair, KeypairData};
    match private.key_data() {
        KeypairData::Ed25519(kp) => Ok(kp.try_sign(challenge).map_err(|e| e.to_string())?),
        KeypairData::Ecdsa(EcdsaKeypair::NistP384 {
            private: secret, ..
        }) => {
            let signing_key = p384::ecdsa::SigningKey::from_slice(secret.as_slice())
                .map_err(|_| "invalid P-384 private scalar")?;
            let sig: p384::ecdsa::Signature = signing_key
                .try_sign(challenge)
                .map_err(|_| "P-384 signing failed")?;
            let normalized = sig.normalize_s();
            Signature::try_from(normalized).map_err(|e| e.to_string().into())
        }
        KeypairData::Rsa(kp) => {
            let signing_key = rsa::pkcs1v15::SigningKey::<Sha512>::new(rsa_private_key(kp)?);
            // Constant-time rsa 0.10 + OS RNG blinding while preserving deterministic PKCS#1 v1.5 bytes.
            let mut rng = os_rng();
            let sig = signing_key
                .try_sign_with_rng(&mut rng, challenge)
                .map_err(|_| "RSA-SHA2-512 signing failed")?;
            let bytes = Zeroizing::new(sig.to_vec());
            Signature::new(
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
                bytes.as_slice(),
            )
            .map_err(|e| e.to_string().into())
        }
        _ => Err("unsupported private key algorithm".into()),
    }
}

pub fn read_public(path: &Path) -> Result<PublicKey> {
    PublicKey::from_openssh(fs::read_to_string(path)?.trim())
        .map_err(|_| "invalid configured SSH public identity".into())
}

pub fn encrypt_pq(recipient: &age::pq::Recipient, plaintext: &[u8]) -> Result<Vec<u8>> {
    age::encrypt(recipient, plaintext).map_err(|e| format!("PQ wrapping failed: {e}").into())
}

pub fn decrypt_identity(
    identity: &WrappingIdentity,
    metadata: &Metadata,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let decryptor = age::Decryptor::new(ciphertext).map_err(|_| "invalid wrapped credential")?;
    let mut reader = match (metadata.version, identity) {
        (3, WrappingIdentity::Pq(id)) => {
            decryptor.decrypt(std::iter::once(id as &dyn age::Identity))
        }
        (1 | 2, WrappingIdentity::LegacyX25519(id)) => {
            decryptor.decrypt(std::iter::once(id as &dyn age::Identity))
        }
        _ => return Err("wrapped credential version does not match derived identity".into()),
    }
    .map_err(|_| "cannot unlock forwarder key with the sender identity")?;
    // Read through EOF before exposing plaintext, so truncation/authentication
    // failure cannot result in loading a partially verified credential.
    let mut plaintext = Zeroizing::new(Vec::new());
    (&mut reader)
        .take(MAX_KEY_SIZE as u64 + 1)
        .read_to_end(&mut plaintext)
        .map_err(|_| "wrapped credential authentication failed")?;
    if plaintext.len() > MAX_KEY_SIZE {
        return Err("wrapped credential exceeds size limit".into());
    }
    Ok(plaintext)
}

/// The bundle stores only public derivation metadata and encrypted key bytes.
/// Publishing never rewrites the bundle.
pub struct Bundle {
    pub metadata: Metadata,
    pub ciphertext: Vec<u8>,
}

pub fn read_bounded(reader: impl Read, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("input exceeds credential size limit".into());
    }
    Ok(bytes)
}

pub fn read_bounded_utf8(reader: impl Read, limit: usize, label: &str) -> Result<String> {
    let bytes = read_bounded(reader, limit)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| format!("{label} must be valid UTF-8").into())
}

pub fn parse_private(plaintext: &[u8]) -> Result<PrivateKey> {
    if plaintext.len() > MAX_KEY_SIZE {
        return Err("input exceeds credential size limit".into());
    }
    let key = PrivateKey::from_openssh(plaintext)
        .map_err(|_| "credential must be an unencrypted OpenSSH private key")?;
    if key.is_encrypted() {
        return Err("credential must be an unencrypted OpenSSH private key".into());
    }
    validate_user_public(key.public_key(), "forwarder key")?;
    if let ssh_key::private::KeypairData::Rsa(kp) = key.key_data() {
        let _ = rsa_private_key(kp)?;
    }
    Ok(key)
}

impl Bundle {
    pub fn read(reader: impl Read) -> Result<Self> {
        let bytes = read_bounded(reader, MAX_BUNDLE_SIZE)?;
        let (payload, version) = if let Some(payload) = bytes.strip_prefix(BUNDLE_HEADER) {
            (payload, 3)
        } else if let Some(payload) = bytes.strip_prefix(b"git-porter wrapped-key v2\n") {
            (payload, 2)
        } else if let Some(payload) = bytes.strip_prefix(b"git-porter wrapped-key v1\n") {
            (payload, 1)
        } else {
            return Err(
                "unsupported wrapped-key format; only git-porter v1/v2/v3 bundles are supported"
                    .into(),
            );
        };
        let newline = payload
            .iter()
            .position(|byte| *byte == b'\n')
            .filter(|position| *position <= 256)
            .ok_or("missing wrapped-key derivation metadata")?;
        let metadata = Metadata::parse(std::str::from_utf8(&payload[..newline])?)?;
        if metadata.version != version {
            return Err("bundle header and metadata versions disagree".into());
        }
        let ciphertext = &payload[newline + 1..];
        if ciphertext.is_empty() || ciphertext.len() > MAX_CIPHERTEXT_SIZE {
            return Err("invalid wrapped-key ciphertext size".into());
        }
        Ok(Self {
            metadata,
            ciphertext: ciphertext.to_vec(),
        })
    }

    pub fn write(&self, mut output: impl Write) -> Result<()> {
        if self.ciphertext.is_empty() || self.ciphertext.len() > MAX_CIPHERTEXT_SIZE {
            return Err("invalid wrapped-key ciphertext size".into());
        }
        output.write_all(match self.metadata.version {
            3 => BUNDLE_HEADER,
            2 => b"git-porter wrapped-key v2\n",
            _ => b"git-porter wrapped-key v1\n",
        })?;
        writeln!(output, "{}", self.metadata.encode()?)?;
        output.write_all(&self.ciphertext)?;
        Ok(())
    }
}

/// Public enrollment token: source key, derivation metadata and PQ age recipient.
/// It deliberately contains neither the signature nor the derived private identity.
pub struct PublicWrapping {
    pub request: crate::credentials::derivation::Request,
    pub recipient: age::pq::Recipient,
}
impl PublicWrapping {
    pub fn encode(&self) -> Result<String> {
        let request = self.request.encode()?;
        let recipient_text = self.recipient.to_string();
        let decoded = CheckedHrpstring::new::<Bech32Long>(&recipient_text)
            .map_err(|_| "invalid PQ wrapping recipient")?;
        let recipient_bytes: Vec<u8> = decoded.byte_iter().collect();
        let mut bytes = vec![2];
        bytes.extend(u16::try_from(request.len())?.to_be_bytes());
        bytes.extend(request);
        bytes.extend(recipient_bytes);
        Ok(bech32::encode_upper::<Bech32Long>(
            Hrp::parse("git-porter-wrap")?,
            &bytes,
        )?)
    }
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_TOKEN_SIZE {
            return Err("public wrapping token exceeds limit".into());
        }
        let decoded = CheckedHrpstring::new::<Bech32Long>(text.trim())
            .map_err(|_| "invalid public wrapping token checksum or encoding")?;
        let bytes: Vec<_> = decoded.byte_iter().collect();
        if decoded.hrp() != Hrp::parse("git-porter-wrap")? || bytes.len() < 4 || bytes[0] != 2 {
            return Err("unsupported public wrapping token version".into());
        }
        let size = u16::from_be_bytes([bytes[1], bytes[2]]) as usize;
        let rest = bytes.get(3..).ok_or("truncated public wrapping token")?;
        let request = crate::credentials::derivation::Request::parse(
            rest.get(..size)
                .ok_or("truncated public wrapping request")?,
        )?;
        if !request.metadata.current_version() {
            return Err("public wrapping token requires current derivation domain".into());
        }
        let recipient_bytes = rest
            .get(size..)
            .filter(|b| !b.is_empty())
            .ok_or("missing public wrapping recipient")?;
        let encoded_recipient =
            bech32::encode_lower::<Bech32Long>(Hrp::parse("age1pq")?, recipient_bytes)?;
        let recipient = encoded_recipient
            .parse::<age::pq::Recipient>()
            .map_err(|_| "invalid public wrapping recipient")?;
        Ok(Self { request, recipient })
    }
    pub fn is_token(text: &str) -> bool {
        text.trim()
            .to_ascii_lowercase()
            .starts_with("git-porter-wrap1")
    }
}

#[cfg(test)]
mod lock_tests {
    #[test]
    fn bundle_lock_serializes_different_repositories_and_key_creation() {
        let temp = tempfile::tempdir().unwrap();
        let first = crate::credentials::keys::Lock::acquire(temp.path()).unwrap();
        assert!(crate::credentials::keys::Lock::acquire(temp.path()).is_err());
        drop(first);
        assert!(crate::credentials::keys::Lock::acquire(temp.path()).is_ok());
    }
}

#[cfg(test)]
mod format_tests {
    use crate::credentials::{
        derivation::Request,
        wrapping::{self, Bundle, Metadata, PublicWrapping, WrappingIdentity},
    };
    use signature::Signer;
    use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PrivateKey};

    #[test]
    fn wrapping_roundtrip_and_domain_separation_pq_v3() {
        let source = PrivateKey::random(&mut wrapping::os_rng(), Algorithm::Ed25519).unwrap();
        let private = PrivateKey::random(
            &mut wrapping::os_rng(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
        )
        .unwrap();
        let text = private.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let request = Request::new(
            source.public_key().clone(),
            Metadata::generate(source.public_key()).unwrap(),
        )
        .unwrap();
        let signature = wrapping::sign_private_key(
            &source,
            &request.metadata.challenge(source.public_key()).unwrap(),
        )
        .unwrap();
        let response: Vec<u8> = signature.try_into().unwrap();
        let identity = request.identity(&response).unwrap();
        let recipient = match &identity {
            WrappingIdentity::Pq(id) => id.to_public(),
            WrappingIdentity::LegacyX25519(_) => panic!("expected PQ identity"),
        };
        let bundle = Bundle {
            metadata: request.metadata,
            ciphertext: wrapping::encrypt_pq(&recipient, text.as_bytes()).unwrap(),
        };
        let mut encoded = Vec::new();
        bundle.write(&mut encoded).unwrap();
        let bundle = Bundle::read(&encoded[..]).unwrap();
        assert!(bundle.metadata.current_version());
        let plaintext =
            wrapping::decrypt_identity(&identity, &bundle.metadata, &bundle.ciphertext).unwrap();
        assert_eq!(plaintext.as_slice(), text.as_bytes());
        let challenge = bundle.metadata.challenge(source.public_key()).unwrap();
        assert!(challenge.starts_with(b"git-porter/v3/publication\0"));
        let mut foreign = b"age-plugin-sshagent/v1/derive\0".to_vec();
        foreign.extend_from_slice(&challenge[b"git-porter/v3/publication\0".len()..]);
        let signature: ssh_key::Signature = source.try_sign(&foreign).unwrap();
        assert!(
            bundle
                .metadata
                .from_signature(source.public_key(), &signature)
                .is_err()
        );
        assert!(Bundle::read(&b"git-ssh-access wrapped-key v1\n"[..]).is_err());
        assert!(Metadata::parse("AGE-PLUGIN-SSHAGENT-1BAD").is_err());
    }

    #[test]
    fn p384_rfc6979_low_s_canonicality_and_trailing_signature_rejection() {
        let source = PrivateKey::random(
            &mut wrapping::os_rng(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
        )
        .unwrap();
        assert!(!wrapping::supports_agent_derivation(source.public_key()));
        let request = Request::generate(source.public_key().clone()).unwrap();
        let challenge = request.metadata.challenge(source.public_key()).unwrap();
        let sig1 = wrapping::sign_private_key(&source, &challenge).unwrap();
        let sig2 = wrapping::sign_private_key(&source, &challenge).unwrap();
        assert_eq!(
            sig1.as_bytes(),
            sig2.as_bytes(),
            "P-384 RFC 6979 must be deterministic"
        );
        // Flip s to n - s (valid high-S ECDSA signature) and verify unlock derivation rejects it.
        let p384_sig = p384::ecdsa::Signature::try_from(&sig1).unwrap();
        assert_eq!(p384_sig.normalize_s(), p384_sig, "signer must emit low-S");
        let high_s = p384::ecdsa::Signature::from_scalars(*p384_sig.r(), -*p384_sig.s()).unwrap();
        assert_ne!(high_s.normalize_s(), high_s);
        let high_s_ssh = ssh_key::Signature::try_from(high_s).unwrap();
        assert!(
            request
                .metadata
                .from_signature(source.public_key(), &high_s_ssh)
                .is_err(),
            "high-S P-384 unlock signature must be rejected"
        );

        let wire: Vec<u8> = sig1.try_into().unwrap();
        // Trailing garbage after a valid SSH signature blob must be rejected.
        let mut with_suffix = wire.clone();
        with_suffix.extend_from_slice(b"trailing");
        assert!(wrapping::parse_signature_exact(&with_suffix).is_err());
        assert!(request.identity(&with_suffix).is_err());

        let identity = request.identity(&wire).unwrap();
        let recipient = match &identity {
            WrappingIdentity::Pq(id) => id.to_public(),
            WrappingIdentity::LegacyX25519(_) => panic!("expected PQ identity"),
        };
        let token = PublicWrapping { request, recipient };
        let encoded = token.encode().unwrap();
        assert!(PublicWrapping::is_token(&encoded));
        let parsed = PublicWrapping::parse(&encoded).unwrap();
        assert_eq!(parsed.recipient, token.recipient);
        let ct = wrapping::encrypt_pq(&parsed.recipient, b"p384-forge-key").unwrap();
        let pt = wrapping::decrypt_identity(&identity, &parsed.request.metadata, &ct).unwrap();
        assert_eq!(&*pt, b"p384-forge-key");
    }

    #[test]
    fn short_scalar_p384_openssh_private_keys_decode_cleanly() {
        // Deterministic 47-byte P-384 scalar (leading zero byte stripped by OpenSSH mpint).
        let mut scalar = [0u8; 48];
        scalar[1] = 0x42;
        for (i, b) in scalar[2..].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(1);
        }
        let secret = p384::SecretKey::from_slice(&scalar).unwrap();
        let key = PrivateKey::new(
            ssh_key::private::KeypairData::Ecdsa(ssh_key::private::EcdsaKeypair::NistP384 {
                public: secret.public_key().into(),
                private: secret.into(),
            }),
            "short-scalar-test",
        )
        .unwrap();
        let pem = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let decoded = wrapping::parse_private(pem.as_bytes()).unwrap();
        assert_eq!(decoded.public_key().key_data(), key.public_key().key_data());
        let sig = wrapping::sign_private_key(&decoded, b"short-scalar-msg").unwrap();
        use signature::Verifier;
        key.public_key()
            .key_data()
            .verify(b"short-scalar-msg", &sig)
            .unwrap();
    }

    #[test]
    fn existing_v1_and_v2_bundles_stay_readable_without_rewriting() {
        for version in [1u8, 2u8] {
            let source = PrivateKey::random(&mut wrapping::os_rng(), Algorithm::Ed25519).unwrap();
            let mut metadata = Metadata::generate(source.public_key()).unwrap();
            metadata.version = version;
            let request = Request::new(source.public_key().clone(), metadata).unwrap();
            let signature: ssh_key::Signature = source
                .try_sign(&request.metadata.challenge(source.public_key()).unwrap())
                .unwrap();
            let wire: Vec<u8> = signature.try_into().unwrap();
            let identity = request.identity(&wire).unwrap();
            let recipient = match &identity {
                WrappingIdentity::LegacyX25519(id) => id.to_public(),
                WrappingIdentity::Pq(_) => panic!("expected legacy X25519 identity"),
            };
            let bundle = Bundle {
                metadata: request.metadata,
                ciphertext: age::encrypt(&recipient, b"forge-key").unwrap(),
            };
            let mut encoded = Vec::new();
            bundle.write(&mut encoded).unwrap();
            let restored = Bundle::read(&encoded[..]).unwrap();
            assert!(!restored.metadata.current_version());
            assert_eq!(restored.metadata.version(), version);
            assert_eq!(
                &*wrapping::decrypt_identity(&identity, &restored.metadata, &restored.ciphertext)
                    .unwrap(),
                b"forge-key"
            );
            let mut roundtrip = Vec::new();
            restored.write(&mut roundtrip).unwrap();
            assert_eq!(encoded, roundtrip);
        }
    }

    #[test]
    fn key_policy_accepts_p384_ed25519_and_rejects_small_rsa_and_p256() {
        use ssh_key::{
            Mpint,
            private::{KeypairData, RsaKeypair, RsaPrivateKey},
            public::RsaPublicKey,
        };
        let integer = |value| Mpint::from_bytes(&[value]).unwrap();
        let tiny_rsa = PrivateKey::new(
            KeypairData::Rsa(
                RsaKeypair::new(
                    RsaPublicKey::new(integer(3), integer(55)).unwrap(),
                    RsaPrivateKey::new(integer(27), integer(1), integer(5), integer(11)).unwrap(),
                )
                .unwrap(),
            ),
            "",
        )
        .unwrap()
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap();
        assert!(PrivateKey::from_openssh(tiny_rsa.as_bytes()).is_ok());
        assert!(wrapping::parse_private(tiny_rsa.as_bytes()).is_err());

        // 3072-bit RSA is accepted as a forge host key (GitHub) but rejected as a user key.
        let temp = tempfile::tempdir().unwrap();
        let keygen = |path: &std::path::Path, bits: &str| {
            let mut cmd = std::process::Command::new("ssh-keygen");
            cmd.env("HOME", temp.path());
            for (k, _) in
                std::env::vars_os().filter(|(k, _)| k.to_string_lossy().starts_with("XDG_"))
            {
                cmd.env_remove(k);
            }
            assert!(
                cmd.args(["-q", "-t", "rsa", "-b", bits, "-N", "", "-f"])
                    .arg(path)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        let rsa3072_path = temp.path().join("rsa3072");
        keygen(&rsa3072_path, "3072");
        let rsa3072_bytes = std::fs::read(&rsa3072_path).unwrap();
        let rsa3072 = PrivateKey::from_openssh(&rsa3072_bytes).unwrap();
        assert!(wrapping::validate_host_public(rsa3072.public_key()).is_ok());
        assert!(wrapping::validate_user_public(rsa3072.public_key(), "source key").is_err());
        assert!(wrapping::parse_private(&rsa3072_bytes).is_err());

        // 4096-bit RSA is accepted and signs/verifies cleanly via constant-time rsa-sha2-512.
        let rsa4096_path = temp.path().join("rsa4096");
        keygen(&rsa4096_path, "4096");
        let rsa4096_bytes = std::fs::read(&rsa4096_path).unwrap();
        let rsa4096 = wrapping::parse_private(&rsa4096_bytes).unwrap();
        assert!(wrapping::validate_user_public(rsa4096.public_key(), "source key").is_ok());
        assert!(wrapping::supports_agent_derivation(rsa4096.public_key()));
        let sig1 = wrapping::sign_private_key(&rsa4096, b"deterministic-rsa").unwrap();
        let sig2 = wrapping::sign_private_key(&rsa4096, b"deterministic-rsa").unwrap();
        assert_eq!(sig1.as_bytes(), sig2.as_bytes());
        assert_eq!(
            sig1.algorithm(),
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512)
            }
        );
        use signature::Verifier;
        rsa4096
            .public_key()
            .key_data()
            .verify(b"deterministic-rsa", &sig1)
            .unwrap();

        // Encrypted OpenSSH private keys are detected and rejected by parse_private.
        let enc_path = temp.path().join("enc_p384");
        let mut enc_cmd = std::process::Command::new("ssh-keygen");
        enc_cmd.env("HOME", temp.path());
        for (k, _) in std::env::vars_os().filter(|(k, _)| k.to_string_lossy().starts_with("XDG_")) {
            enc_cmd.env_remove(k);
        }
        assert!(
            enc_cmd
                .args(["-q", "-t", "ecdsa", "-b", "384", "-N", "test-pass", "-f"])
                .arg(&enc_path)
                .status()
                .unwrap()
                .success()
        );
        let enc_bytes = std::fs::read(&enc_path).unwrap();
        assert!(PrivateKey::from_openssh(&enc_bytes).unwrap().is_encrypted());
        assert!(wrapping::parse_private(&enc_bytes).is_err());

        // Every built-in forge host key must pass validate_host_public.
        for line in crate::server::host_trust::KEYS.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            let host_key = ssh_key::PublicKey::from_openssh(&fields[1..].join(" ")).unwrap();
            wrapping::validate_host_public(&host_key).unwrap();
        }

        let p384 = PrivateKey::random(
            &mut wrapping::os_rng(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
        )
        .unwrap();
        assert!(
            wrapping::parse_private(p384.to_openssh(ssh_key::LineEnding::LF).unwrap().as_bytes())
                .is_ok()
        );

        let ed = PrivateKey::random(&mut wrapping::os_rng(), Algorithm::Ed25519)
            .unwrap()
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();
        assert!(wrapping::parse_private(ed.as_bytes()).is_ok());
        assert!(wrapping::parse_private(b"not a private key").is_err());
        assert!(wrapping::parse_private(&vec![0; wrapping::MAX_KEY_SIZE + 1]).is_err());

        // Reject P-256 public key (256-bit ECC).
        let p256_pub = ssh_key::PublicKey::from_openssh(
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
        )
        .unwrap();
        assert!(wrapping::validate_user_public(&p256_pub, "source key").is_err());
        assert!(wrapping::validate_host_public(&p256_pub).is_err());
    }

    #[test]
    fn fixed_v3_derivation_vectors_are_byte_stable() {
        use sha2::{Digest, Sha256};
        let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        let derive_digests = |key: &PrivateKey, salt: [u8; 16]| -> (String, String) {
            let meta = Metadata {
                version: 3,
                fingerprint: wrapping::fingerprint(key.public_key()).unwrap(),
                salt,
            };
            let challenge = meta.challenge(key.public_key()).unwrap();
            let sig = wrapping::sign_private_key(key, &challenge).unwrap();
            let id = meta.from_signature(key.public_key(), &sig).unwrap();
            let recipient = id.into_pq_recipient().unwrap().to_string();
            assert!(recipient.starts_with("age1pq1"));
            (
                hex(&Sha256::digest(sig.as_bytes())),
                hex(&Sha256::digest(recipient.as_bytes())),
            )
        };

        // Fixed Ed25519 key + fixed salt.
        let ed = PrivateKey::new(
            ssh_key::private::KeypairData::Ed25519(ssh_key::private::Ed25519Keypair::from_seed(
                &[0x42; 32],
            )),
            "",
        )
        .unwrap();
        let (ed_sig_sha, ed_rec_sha) = derive_digests(&ed, [0x11; 16]);
        // Fixed ECDSA P-384 key + fixed salt (low-S RFC 6979).
        let p384_secret = p384::SecretKey::from_slice(&[0x33; 48]).unwrap();
        let p384 = PrivateKey::new(
            ssh_key::private::KeypairData::Ecdsa(ssh_key::private::EcdsaKeypair::NistP384 {
                public: p384_secret.public_key().into(),
                private: p384_secret.into(),
            }),
            "",
        )
        .unwrap();
        let (p384_sig_sha, p384_rec_sha) = derive_digests(&p384, [0x22; 16]);
        assert_eq!(
            (
                ed_sig_sha.as_str(),
                ed_rec_sha.as_str(),
                p384_sig_sha.as_str(),
                p384_rec_sha.as_str()
            ),
            (
                "15a413819c60765bf02b41b136172b55a03012d15d1899192fd45008c2e72e15",
                "49552983fff3497b8dcc1355eaa29975d547a772f91140a9bed4ee49cfdaa842",
                "232ea48ffec0a1f609c3b5095ec55982df2093d54ff1fe314670175ae5c5e13d",
                "f5fd969888c5a8bfae5c47a315e89b85c56a511e90e87b79a444fb21f5e1798b",
            )
        );
    }
}
