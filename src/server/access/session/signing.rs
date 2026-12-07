//! Fresh approval validation and memory-only unlocking; stored ciphertext stays unchanged.
//! @ref LLP 0001#ownership
use crate::{
    Result, credentials::wrapping, runtime::push_result::Reason,
    server::publication::policy::Policy,
};
use std::fs;

pub(super) fn unlock(
    policy: &Policy,
    reason: &mut Reason,
    approval: crate::credentials::derivation::Approval,
    sign: impl FnOnce(&crate::credentials::derivation::PublishRequest) -> Result<Vec<u8>>,
) -> Result<ssh_key::PrivateKey> {
    *reason = Reason::CredentialsUnavailable;
    let bundle = wrapping::Bundle::read(fs::File::open(&policy.wrapped)?)?;
    let source = wrapping::read_public(&policy.source)?;
    let expected = wrapping::read_public(&policy.public)?;
    wrapping::validate_user_public(&expected, "forwarder key")?;
    let derive = crate::credentials::derivation::PublishRequest::new(
        source,
        bundle.metadata.clone(),
        approval,
    )?;

    *reason = Reason::SenderRefused;
    let response = zeroize::Zeroizing::new(sign(&derive)?);

    let identity = derive.identity(&response)?;
    *reason = Reason::CredentialsUnavailable;
    drop(response);
    let plaintext = wrapping::decrypt_identity(&identity, &bundle.metadata, &bundle.ciphertext)?;
    drop(identity);
    let private = wrapping::parse_private(&plaintext)?;
    drop(plaintext);
    if private.public_key().key_data() != expected.key_data() {
        return Err("publication public sidecar does not match wrapped key".into());
    }
    Ok(private)
}

#[cfg(test)]
mod tests {
    use super::*;
    use signature::Signer;

    #[test]
    fn credential_failures_are_classified_at_the_correct_boundary() {
        for (failure, expected_reason, message) in [
            ("success", Reason::CredentialsUnavailable, ""),
            (
                "source",
                Reason::CredentialsUnavailable,
                "source public key does not match",
            ),
            (
                "public",
                Reason::CredentialsUnavailable,
                "public sidecar does not match",
            ),
            ("refused", Reason::SenderRefused, "sender refused signing"),
            ("signature", Reason::SenderRefused, "approval signature"),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let key = || {
                ssh_key::PrivateKey::random(&mut wrapping::os_rng(), ssh_key::Algorithm::Ed25519)
                    .unwrap()
            };
            let source = key();
            let forwarder = key();
            let other = key();
            let metadata = wrapping::Metadata::generate(source.public_key()).unwrap();
            let signature = wrapping::sign_private_key(
                &source,
                &metadata.challenge(source.public_key()).unwrap(),
            )
            .unwrap();
            let identity = metadata
                .from_signature(source.public_key(), &signature)
                .unwrap();
            let recipient = identity.into_pq_recipient().unwrap();
            let plaintext = forwarder.to_openssh(ssh_key::LineEnding::LF).unwrap();
            let bundle = wrapping::Bundle {
                metadata,
                ciphertext: wrapping::encrypt_pq(&recipient, plaintext.as_bytes()).unwrap(),
            };
            let policy = Policy::read(
                directory.path(),
                &directory.path().join("known_hosts"),
                &Default::default(),
            )
            .unwrap();
            bundle
                .write(fs::File::create(&policy.wrapped).unwrap())
                .unwrap();
            for (path, public) in [
                (
                    &policy.source,
                    if failure == "source" {
                        other.public_key()
                    } else {
                        source.public_key()
                    },
                ),
                (
                    &policy.public,
                    if failure == "public" {
                        other.public_key()
                    } else {
                        forwarder.public_key()
                    },
                ),
            ] {
                fs::write(path, public.to_openssh().unwrap()).unwrap();
            }
            let original = fs::read(&policy.wrapped).unwrap();
            let mut captured = None;
            let mut first_nonce = None;
            let mut called = false;
            let mut reason = Reason::PolicyRefused;
            let approval = crate::credentials::derivation::Approval::new(
                "/receiver/repo",
                "git@forge.example:org/repo",
                "refs/heads/work/test",
                &"a".repeat(40),
                "ff",
                "",
            )
            .unwrap();
            let result = unlock(&policy, &mut reason, approval, |request| {
                called = true;
                first_nonce = Some(request.approval.nonce);
                if failure == "refused" {
                    return Err("sender refused signing".into());
                }
                if failure == "signature" {
                    let mut bad = Vec::new();
                    let dummy: Vec<u8> =
                        ssh_key::Signature::new(ssh_key::Algorithm::Ed25519, [0; 64])
                            .unwrap()
                            .try_into()
                            .unwrap();
                    crate::runtime::ssh_wire::string(&mut bad, &dummy);
                    crate::runtime::ssh_wire::string(&mut bad, &dummy);
                    return Ok(bad);
                }
                let mut response = Vec::new();
                for challenge in [
                    request.current.metadata.challenge(source.public_key())?,
                    request.approval_challenge()?,
                ] {
                    let signature: ssh_key::Signature = source.try_sign(&challenge).unwrap();
                    let wire: Vec<u8> = signature.try_into().unwrap();
                    crate::runtime::ssh_wire::string(&mut response, &wire);
                }
                captured = Some(response.clone());
                Ok(response)
            });
            if failure == "success" {
                assert_eq!(result.unwrap().public_key(), forwarder.public_key());
                let approval = crate::credentials::derivation::Approval::new(
                    "/receiver/repo",
                    "git@forge.example:org/repo",
                    "refs/heads/work/test",
                    &"a".repeat(40),
                    "ff",
                    "",
                )
                .unwrap();
                let replay = unlock(&policy, &mut reason, approval, |request| {
                    assert_ne!(Some(request.approval.nonce), first_nonce);
                    // The fixed part is still valid, but the complete old response
                    // must not authorize a fresh receiver session.
                    let mut split = captured.as_ref().unwrap().as_slice();
                    let unlock_wire = crate::runtime::ssh_wire::take(&mut split).unwrap();
                    request.current.identity(unlock_wire)?;
                    Ok(captured.take().unwrap())
                });
                assert!(
                    replay
                        .unwrap_err()
                        .to_string()
                        .contains("approval signature")
                );
            } else {
                let error = result.unwrap_err();
                assert_eq!(reason, expected_reason, "{failure}: {error}");
                assert!(error.to_string().contains(message), "{failure}: {error}");
            }
            assert_eq!(called, failure != "source", "{failure}");
            assert_eq!(fs::read(&policy.wrapped).unwrap(), original, "{failure}");
        }
    }

    #[test]
    fn frozen_legacy_v1_and_v2_ed25519_bundles_unlock_without_rewriting() {
        use hkdf::Hkdf;
        use sha2::Sha256;
        // Fixed Ed25519 source & forwarder seeds plus fixed salt so v1/v2 compatibility
        // is verified against exact historical domains and bundle headers.
        let source = ssh_key::PrivateKey::new(
            ssh_key::private::KeypairData::Ed25519(ssh_key::private::Ed25519Keypair::from_seed(
                &[0x42; 32],
            )),
            "",
        )
        .unwrap();
        let forwarder = ssh_key::PrivateKey::new(
            ssh_key::private::KeypairData::Ed25519(ssh_key::private::Ed25519Keypair::from_seed(
                &[0x24; 32],
            )),
            "",
        )
        .unwrap();
        let salt = [0x11u8; 16];
        let fp = source.public_key().fingerprint(ssh_key::HashAlg::Sha256);
        let fp_bytes = fp.as_bytes();
        let plaintext = forwarder.to_openssh(ssh_key::LineEnding::LF).unwrap();

        for (version, header, domain, hkdf_prefix) in [
            (
                1u8,
                b"git-porter wrapped-key v1\n".as_slice(),
                b"git-porter/v1/publication\0".as_slice(),
                b"git-porter/v1/publication/x25519\0".as_slice(),
            ),
            (
                2u8,
                b"git-porter wrapped-key v2\n".as_slice(),
                b"git-porter/v2/publication\0".as_slice(),
                b"git-porter/v2/publication/x25519\0".as_slice(),
            ),
        ] {
            let mut raw_meta = Vec::with_capacity(49);
            raw_meta.push(version);
            raw_meta.extend_from_slice(fp_bytes);
            raw_meta.extend_from_slice(&salt);
            let meta_str = bech32::encode_upper::<bech32::Bech32>(
                bech32::Hrp::parse("git-porter-").unwrap(),
                &raw_meta,
            )
            .unwrap();
            let mut challenge = domain.to_vec();
            challenge.extend_from_slice(&salt);
            let unlock_sig: ssh_key::Signature = source.try_sign(&challenge).unwrap();
            let mut info = hkdf_prefix.to_vec();
            info.extend_from_slice(fp_bytes);
            let mut secret = [0u8; 32];
            Hkdf::<Sha256>::new(Some(&salt), unlock_sig.as_bytes())
                .expand(&info, &mut secret)
                .unwrap();
            let id_str = bech32::encode::<bech32::Bech32>(
                bech32::Hrp::parse("age-secret-key-").unwrap(),
                &secret,
            )
            .unwrap()
            .to_ascii_uppercase();
            let identity: age::x25519::Identity = id_str.parse().unwrap();
            let recipient = identity.to_public();
            let ciphertext = age::encrypt(&recipient, plaintext.as_bytes()).unwrap();
            let mut bundle_bytes = header.to_vec();
            bundle_bytes.extend_from_slice(meta_str.as_bytes());
            bundle_bytes.push(b'\n');
            bundle_bytes.extend_from_slice(&ciphertext);

            let directory = tempfile::tempdir().unwrap();
            let policy = Policy::read(
                directory.path(),
                &directory.path().join("known_hosts"),
                &Default::default(),
            )
            .unwrap();
            fs::write(&policy.wrapped, &bundle_bytes).unwrap();
            fs::write(&policy.source, source.public_key().to_openssh().unwrap()).unwrap();
            fs::write(&policy.public, forwarder.public_key().to_openssh().unwrap()).unwrap();

            let approval = crate::credentials::derivation::Approval::new(
                "/receiver/repo",
                "git@forge.example:org/repo",
                "refs/heads/work/test",
                &"a".repeat(40),
                "ff",
                "",
            )
            .unwrap();
            let mut reason = Reason::PolicyRefused;
            let unlocked = unlock(&policy, &mut reason, approval, |request| {
                let mut response = Vec::new();
                for msg in [
                    request.current.metadata.challenge(source.public_key())?,
                    request.approval_challenge()?,
                ] {
                    let sig: ssh_key::Signature = source.try_sign(&msg).unwrap();
                    let wire: Vec<u8> = sig.try_into().unwrap();
                    crate::runtime::ssh_wire::string(&mut response, &wire);
                }
                Ok(response)
            })
            .unwrap();
            assert_eq!(unlocked.public_key(), forwarder.public_key());
            assert_eq!(
                fs::read(&policy.wrapped).unwrap(),
                bundle_bytes,
                "legacy v{version} bundle must remain unchanged after unlock"
            );
        }
    }
}
