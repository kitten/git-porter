//! Verify OpenSSH session-bind and the exact userauth message before signing.
use crate::{
    Result,
    credentials::wrapping::{
        agent_sign_spec, expected_signature_algorithm, parse_signature_exact, validate_host_public,
    },
    runtime::ssh_wire::take,
};
use signature::Verifier;
use ssh_key::PublicKey;

pub(super) struct Binding {
    pub session: Vec<u8>,
    pub host: PublicKey,
}
pub(super) fn bind(mut input: &[u8], hosts: &[PublicKey]) -> Result<Binding> {
    if take(&mut input)? != b"session-bind@openssh.com" {
        return Err("unsupported agent extension".into());
    }
    let host = PublicKey::from_bytes(take(&mut input)?).map_err(|e| e.to_string())?;
    let session = take(&mut input)?.to_vec();
    let signature = parse_signature_exact(take(&mut input)?)?;
    validate_host_public(&host)?;
    let valid_host_sig = signature.algorithm() == expected_signature_algorithm(&host)?;
    if !valid_host_sig
        || input != [0]
        || session.is_empty()
        || session.len() > 128
        || !hosts.iter().any(|h| h.key_data() == host.key_data())
    {
        return Err("untrusted or forwarded session binding".into());
    }
    host.key_data()
        .verify(&session, &signature)
        .map_err(|e| e.to_string())?;
    Ok(Binding { session, host })
}

pub(super) fn userauth(
    mut input: &[u8],
    binding: &Binding,
    user: &str,
    key: &PublicKey,
    flags: u32,
) -> Result<()> {
    if take(&mut input)? != binding.session || input.first() != Some(&50) {
        return Err("unbound userauth session".into());
    }
    input = &input[1..];
    if take(&mut input)? != user.as_bytes() || take(&mut input)? != b"ssh-connection" {
        return Err("wrong user or service".into());
    }
    let method = take(&mut input)?;
    if input.first() != Some(&1) {
        return Err("unsigned userauth request".into());
    }
    input = &input[1..];
    let (expected_flags, expected_algo) = agent_sign_spec(key)?;
    if flags != expected_flags {
        return Err("unsupported userauth key algorithm or signing flags".into());
    }
    if take(&mut input)? != expected_algo
        || take(&mut input)? != key.to_bytes().map_err(|e| e.to_string())?
    {
        return Err("wrong userauth key".into());
    }
    match method {
        b"publickey" => (),
        b"publickey-hostbound-v00@openssh.com" => {
            if PublicKey::from_bytes(take(&mut input)?)
                .map_err(|e| e.to_string())?
                .key_data()
                != binding.host.key_data()
            {
                return Err("wrong hostbound key".into());
            }
        }
        _ => return Err("not an SSH publickey authentication request".into()),
    }
    if !input.is_empty() {
        return Err("trailing userauth data".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::ssh_wire::string;
    use signature::Signer;
    use ssh_key::{Algorithm, EcdsaCurve, HashAlg};
    #[test]
    fn validates_host_proof_session_user_service_key_and_hostbound_message() {
        let host = ssh_key::PrivateKey::random(
            &mut crate::credentials::wrapping::os_rng(),
            Algorithm::Ed25519,
        )
        .unwrap();
        let wrong = ssh_key::PrivateKey::random(
            &mut crate::credentials::wrapping::os_rng(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
        )
        .unwrap();
        let signature = host.try_sign(b"session").unwrap();
        let signature: Vec<u8> = signature.try_into().unwrap();
        let mut input = Vec::new();
        string(&mut input, b"session-bind@openssh.com");
        string(&mut input, &host.public_key().to_bytes().unwrap());
        string(&mut input, b"session");
        string(&mut input, &signature);
        input.push(0);
        assert!(bind(&input, &[wrong.public_key().clone()]).is_err());
        let binding = bind(&input, &[host.public_key().clone()]).unwrap();
        *input.last_mut().unwrap() = 1;
        assert!(bind(&input, &[host.public_key().clone()]).is_err());
        let mut request = Vec::new();
        string(&mut request, b"session");
        request.push(50);
        string(&mut request, b"git");
        string(&mut request, b"ssh-connection");
        string(&mut request, b"publickey");
        request.push(1);
        string(&mut request, b"ecdsa-sha2-nistp384");
        string(&mut request, &wrong.public_key().to_bytes().unwrap());
        assert!(userauth(&request, &binding, "git", wrong.public_key(), 0).is_ok());
        assert!(userauth(&request, &binding, "git", wrong.public_key(), 4).is_err());
        assert!(userauth(&request, &binding, "other", wrong.public_key(), 0).is_err());
        assert!(userauth(&request, &binding, "git", host.public_key(), 0).is_err());
        let mut bad = request.clone();
        bad[4] ^= 1;
        assert!(userauth(&bad, &binding, "git", wrong.public_key(), 0).is_err());
        let mut bad = request.clone();
        bad.extend(b"suffix");
        assert!(userauth(&bad, &binding, "git", wrong.public_key(), 0).is_err());
    }

    #[test]
    fn rsa_host_and_forwarder_userauth_enforces_sha2_and_exact_signatures() {
        use rsa::pkcs1v15::SigningKey;
        use sha2::Sha512;
        use signature::{RandomizedSigner, SignatureEncoding};
        let dir = tempfile::tempdir().unwrap();
        let make_rsa = |name: &str, bits: &str| {
            let path = dir.path().join(name);
            let mut cmd = std::process::Command::new(
                crate::server::config::executable("ssh-keygen").unwrap(),
            );
            cmd.env("HOME", dir.path());
            for (k, _) in
                std::env::vars_os().filter(|(k, _)| k.to_string_lossy().starts_with("XDG_"))
            {
                cmd.env_remove(k);
            }
            let status = cmd
                .args(["-q", "-t", "rsa", "-b", bits, "-N", "", "-f"])
                .arg(&path)
                .status()
                .unwrap();
            assert!(status.success());
            ssh_key::PrivateKey::from_openssh(std::fs::read(&path).unwrap()).unwrap()
        };
        let host = make_rsa("host3072", "3072");
        let forwarder = make_rsa("fwd4096", "4096");
        let kp = host.key_data().rsa().unwrap();
        let rsa_priv = rsa::PrivateKey::try_from(kp).unwrap();
        let mut rng = crate::credentials::wrapping::os_rng();
        let sig_bytes = SigningKey::<Sha512>::new(rsa_priv)
            .try_sign_with_rng(&mut rng, b"session")
            .unwrap()
            .to_vec();
        let sig = ssh_key::Signature::new(
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            sig_bytes,
        )
        .unwrap();
        let sig_wire: Vec<u8> = sig.try_into().unwrap();
        let mut input = Vec::new();
        string(&mut input, b"session-bind@openssh.com");
        string(&mut input, &host.public_key().to_bytes().unwrap());
        string(&mut input, b"session");
        string(&mut input, &sig_wire);
        input.push(0);
        let binding = bind(&input, &[host.public_key().clone()]).unwrap();

        // rsa-sha2-256 host signature must be rejected (HostKeyAlgorithms only allows rsa-sha2-512).
        let sig256_bytes = SigningKey::<sha2::Sha256>::new(rsa::PrivateKey::try_from(kp).unwrap())
            .try_sign_with_rng(&mut rng, b"session")
            .unwrap()
            .to_vec();
        let sig256 = ssh_key::Signature::new(
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
            sig256_bytes,
        )
        .unwrap();
        let sig256_wire: Vec<u8> = sig256.try_into().unwrap();
        let mut sha256_input = Vec::new();
        string(&mut sha256_input, b"session-bind@openssh.com");
        string(&mut sha256_input, &host.public_key().to_bytes().unwrap());
        string(&mut sha256_input, b"session");
        string(&mut sha256_input, &sig256_wire);
        sha256_input.push(0);
        assert!(bind(&sha256_input, &[host.public_key().clone()]).is_err());

        // Trailing bytes inside the host signature blob must be rejected.
        let mut padded_sig = sig_wire.clone();
        padded_sig.extend_from_slice(b"trailing");
        let mut bad_input = Vec::new();
        string(&mut bad_input, b"session-bind@openssh.com");
        string(&mut bad_input, &host.public_key().to_bytes().unwrap());
        string(&mut bad_input, b"session");
        string(&mut bad_input, &padded_sig);
        bad_input.push(0);
        assert!(bind(&bad_input, &[host.public_key().clone()]).is_err());

        // RSA-4096 forwarder userauth requires SSH_AGENT_RSA_SHA2_512 (flags=4).
        let mut request = Vec::new();
        string(&mut request, b"session");
        request.push(50);
        string(&mut request, b"git");
        string(&mut request, b"ssh-connection");
        string(&mut request, b"publickey");
        request.push(1);
        string(&mut request, b"rsa-sha2-512");
        string(&mut request, &forwarder.public_key().to_bytes().unwrap());
        assert!(userauth(&request, &binding, "git", forwarder.public_key(), 4).is_ok());
        assert!(userauth(&request, &binding, "git", forwarder.public_key(), 0).is_err());
        assert!(userauth(&request, &binding, "git", forwarder.public_key(), 2).is_err());
    }
}
