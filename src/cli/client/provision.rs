//! Sender participation in a receiver-approved pending key creation.
//! @ref LLP 0001#ownership
use super::destination_host;
use crate::{
    Result,
    credentials::wrapping::{supports_agent_derivation, validate_user_public},
    runtime::protocol::{Budget, DeadlineIo, Kind},
};
use std::{process::Stdio, time::Duration};
pub(crate) fn sign_pending(destination: &str) -> Result<()> {
    crate::runtime::supervision::disable_core_dumps()?;
    destination_host(destination)?;
    let session = crate::runtime::supervision::Session::new()?;
    let mut command = crate::cli::ssh::command(destination, "git-porter-session-v1")?;
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = session.spawn(command)?;
    let result = (|| -> Result<()> {
        let mut input = DeadlineIo::new(
            child.stdout.take().ok_or("missing SSH output")?,
            Duration::from_secs(30),
        );
        let mut output = DeadlineIo::new(
            child.stdin.take().ok_or("missing SSH input")?,
            Duration::from_secs(30),
        );
        input.cancel_on(&session);
        output.cancel_on(&session);
        let mut incoming = Budget::default();
        let mut outgoing = Budget::default();

        outgoing.write(&mut output, Kind::Hello, b"provision-v3")?;
        let payload = incoming.expect(&mut input, Kind::Hello)?;
        if payload != b"provision-v3" {
            return Err("receiver does not support this key-creation protocol".into());
        }

        outgoing.write(&mut output, Kind::Intent, b"provision\0")?;
        let resolved = incoming.expect(&mut input, Kind::Resolved)?;
        if resolved.len() != 32 || !resolved.iter().all(u8::is_ascii_hexdigit) {
            return Err("provisioning job selection mismatch".into());
        }
        let payload = incoming.expect(&mut input, Kind::DeriveV3)?;
        let request = crate::credentials::derivation::Request::parse(&payload)?;
        if !request.metadata.current_version() {
            return Err("receiver requested a legacy wrapping version for key creation".into());
        }
        outgoing.write(&mut output, Kind::Signing, b"")?;
        input.pause()?;
        output.pause()?;
        let mut signer = super::signing::Signer::open(destination, &request.source, &session)?;
        let response = request.sign(
            &mut crate::runtime::protocol::SigningBudget::default(),
            &mut signer,
        )?;
        drop(signer);
        session.check()?;
        input.resume();
        output.resume();
        outgoing.write(&mut output, Kind::SigningDone, b"")?;

        outgoing.write(&mut output, Kind::Signature, &response)?;
        drop(response);
        incoming.expect(&mut input, Kind::Complete)?;
        incoming.close();
        outgoing.close();
        drop(input);
        drop(output);
        if !child.wait()?.success() {
            return Err("receiver key creation did not finish".into());
        }
        eprintln!(
            "Forwarder key saved on the receiver. Register the public key printed there with your forge."
        );
        Ok(())
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn default_local_key() -> Result<Option<ssh_key::PrivateKey>> {
    use crate::{credentials::wrapping, server::publication::policy::runtime_file};
    let mut matches: Vec<ssh_key::PrivateKey> = Vec::new();
    for candidate in super::signing::default_identity_files() {
        let Ok(path) = runtime_file(&candidate, true) else {
            continue;
        };
        let Ok(metadata) = std::fs::metadata(&path) else {
            continue;
        };
        if metadata.len() > wrapping::MAX_KEY_SIZE as u64 {
            continue;
        }
        let Some(key) = std::fs::File::open(&path)
            .ok()
            .and_then(|f| wrapping::read_bounded(f, wrapping::MAX_KEY_SIZE).ok())
            .and_then(|bytes| ssh_key::PrivateKey::from_openssh(&bytes).ok())
        else {
            continue;
        };
        if validate_user_public(key.public_key(), "source key").is_err() {
            continue;
        }
        if !matches
            .iter()
            .any(|k| k.public_key().key_data() == key.public_key().key_data())
        {
            matches.push(key);
        }
    }
    match matches.len() {
        0 => Ok(None),
        1 => Ok(matches.pop()),
        _ => Err(
            "multiple eligible SSH keys exist under ~/.ssh (id_ecdsa, id_ed25519, id_rsa); pass one sender public key or path"
                .into(),
        ),
    }
}

/// Export only a derived PQ public recipient; retain all signing material locally.
pub(crate) fn public_wrapping(value: Option<&str>) -> Result<()> {
    use crate::credentials::{agent::Client, derivation::Request, wrapping};
    use crate::runtime::{protocol::SigningBudget, supervision::Session};
    use std::path::Path;
    let session = Session::new()?;
    let (source, mut signer) = match value {
        Some(value) => {
            let explicit_path = Path::new(value).is_file().then_some(Path::new(value));
            let text = match explicit_path {
                Some(p) => wrapping::read_bounded_utf8(
                    std::fs::File::open(p)?,
                    wrapping::MAX_TOKEN_SIZE,
                    "sender public key file",
                )?,
                None => value.to_owned(),
            };
            if text.trim().contains(['\n', '\r']) {
                return Err("expected one sender public key".into());
            }
            let source =
                ssh_key::PublicKey::from_openssh(text.trim()).map_err(|e| e.to_string())?;
            let signer = super::signing::Signer::local(&source, explicit_path, &session)?;
            (source, signer)
        }
        None => {
            // Check OpenSSH default key files under ~/.ssh first (supports P-384 and
            // headless senders with no ssh-agent), then fall back to SSH_AUTH_SOCK.
            if let Some(key) = default_local_key()? {
                let source = key.public_key().clone();
                let signer = super::signing::Signer::from_local_key(key, &session)?;
                (source, signer)
            } else {
                let socket = std::env::var_os("SSH_AUTH_SOCK").ok_or(
                    "no eligible default SSH key found under ~/.ssh and SSH_AUTH_SOCK is not set; pass a sender .pub path",
                )?;
                let mut agent = Client::connect(Path::new(&socket))?;
                agent.cancel_on(&session);
                let all = agent.list_all_identities()?;
                let mut keys = all
                    .iter()
                    .filter(|k| {
                        validate_user_public(k, "source key").is_ok()
                            && supports_agent_derivation(k)
                    })
                    .cloned();
                let Some(key) = keys.next() else {
                    if all
                        .iter()
                        .any(|k| validate_user_public(k, "source key").is_ok())
                    {
                        return Err(
                            "sender agent only has ECDSA P-384 keys and no matching default ~/.ssh/id_ecdsa file was found; pass the .pub file path (git porter key:create /path/to/key.pub --sign)"
                                .into(),
                        );
                    }
                    return Err(
                        "sender agent has no eligible RSA-4096 or Ed25519 key for agent derivation"
                            .into(),
                    );
                };
                if keys.next().is_some() {
                    return Err(
                        "sender agent has multiple eligible signing keys; pass one sender public key or path"
                            .into(),
                    );
                }
                (key, super::signing::Signer::from_agent(agent, all))
            }
        }
    };
    let request = Request::generate(source)?;
    let signature = request.sign(&mut SigningBudget::default(), &mut signer)?;
    let identity = request.identity(&signature)?;
    drop(signature);
    let token = wrapping::PublicWrapping {
        recipient: identity.into_pq_recipient()?,
        request,
    };
    drop(signer);
    session.check()?;
    eprintln!(
        "Public wrapping token ready. Pipe it into git porter key:create - on the receiver, or enter a token file path in git porter setup.\nThis token contains no private key or signature. Use a new token for each forwarder key."
    );
    println!("{}", token.encode()?);
    Ok(())
}
