//! Sender exact-key signing: direct-file deterministic signing first, then ssh-agent fallback.
//! @ref LLP 0001#sender-bootstrap
use crate::{
    Result,
    credentials::{
        agent::Client,
        derivation::SourceAgent,
        wrapping::{self, supports_agent_derivation, validate_user_public},
    },
    runtime::supervision::Session,
    server::publication::policy::runtime_file,
};
use ssh_key::{HashAlg, PrivateKey, PublicKey, Signature};
use std::path::{Path, PathBuf};

pub(crate) enum Signer {
    Direct(Box<PrivateKey>),
    Agent {
        client: Client,
        cached_identities: Option<Vec<PublicKey>>,
    },
}

fn env_agent_socket() -> Option<PathBuf> {
    std::env::var_os("SSH_AUTH_SOCK")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

impl Signer {
    pub(super) fn open(host: &str, source: &PublicKey, session: &Session) -> Result<Self> {
        session.check()?;
        validate_user_public(source, "source key")?;
        let env_socket = env_agent_socket();
        let selection = match crate::cli::ssh::sender_identities(host, session) {
            Ok(selection) => Some(selection),
            Err(_) if env_socket.is_some() && supports_agent_derivation(source) => None,
            Err(error) => return Err(error),
        };
        let agent_socket = match selection.as_ref().map(|s| &s.agent) {
            Some(crate::cli::ssh::AgentSetting::Socket(path)) => Some(path.clone()),
            Some(crate::cli::ssh::AgentSetting::None) => None,
            Some(crate::cli::ssh::AgentSetting::Env) | None => env_socket,
        };
        let unresolved = selection.as_ref().and_then(|s| s.unresolved.as_deref());
        let files = selection
            .as_ref()
            .map(|s| s.files.as_slice())
            .unwrap_or(&[]);
        Self::open_with(files, agent_socket.as_deref(), unresolved, source, session)
    }
    pub(super) fn from_agent(client: Client, identities: Vec<PublicKey>) -> Self {
        Self::Agent {
            client,
            cached_identities: Some(identities),
        }
    }
    pub(super) fn from_local_key(key: PrivateKey, session: &Session) -> Result<Self> {
        session.check()?;
        let source = key.public_key().clone();
        validate_user_public(&source, "source key")?;
        Self::open_key(key, env_agent_socket().as_deref(), &source, session)
    }
    pub(super) fn local(
        source: &PublicKey,
        candidate_path: Option<&Path>,
        session: &Session,
    ) -> Result<Self> {
        session.check()?;
        validate_user_public(source, "source key")?;
        let files = match candidate_path {
            Some(path) => vec![std::path::absolute(path)?],
            None => default_identity_files(),
        };
        Self::open_with(&files, env_agent_socket().as_deref(), None, source, session)
    }
    fn open_with(
        files: &[PathBuf],
        agent_socket: Option<&Path>,
        unresolved: Option<&str>,
        source: &PublicKey,
        session: &Session,
    ) -> Result<Self> {
        // Always try direct-file deterministic signing first.
        if let Some(key) = load_local_key(files, source)? {
            return Self::open_key(key, agent_socket, source, session);
        }
        if !supports_agent_derivation(source) {
            let detail = unresolved.map(|e| format!(" ({e})")).unwrap_or_default();
            return Err(format!(
                "no local ECDSA P-384 private key file matches sender key {}{detail}; ECDSA P-384 unlocking cannot fall back to ssh-agent because agent ECDSA signatures are randomized",
                source.fingerprint(HashAlg::Sha256),
            )
            .into());
        }
        if let Some(socket) = agent_socket {
            return Self::existing(socket, session);
        }
        if let Some(error) = unresolved {
            return Err(error.into());
        }
        Err(format!(
            "no available SSH identity file or agent matches sender key {}",
            source.fingerprint(HashAlg::Sha256)
        )
        .into())
    }
    fn open_key(
        key: PrivateKey,
        agent_socket: Option<&Path>,
        source: &PublicKey,
        session: &Session,
    ) -> Result<Self> {
        if !key.is_encrypted() {
            return Ok(Self::Direct(Box::new(key)));
        }
        // Encrypted local key file: reuse an eligible unlocked agent for
        // deterministic algorithms (RSA-4096, Ed25519); never prompt on /dev/tty
        // from a supervised Git subprocess.
        if supports_agent_derivation(source)
            && let Some(socket) = agent_socket
            && let Ok((client, identities)) = connect_matching_agent(socket, source, session)
        {
            return Ok(Self::from_agent(client, identities));
        }
        if !supports_agent_derivation(source) {
            return Err(
                "ECDSA P-384 direct-file unlocking requires an unencrypted local OpenSSH private key file; ssh-agent cannot be used because agent ECDSA signatures are randomized"
                    .into(),
            );
        }
        Err(
            "sender private key file is passphrase-encrypted; load it into ssh-agent before sending"
                .into(),
        )
    }
    fn existing(socket: &Path, session: &Session) -> Result<Self> {
        let mut client = Client::connect(socket)?;
        client.cancel_on(session);
        Ok(Self::Agent {
            client,
            cached_identities: None,
        })
    }
}

/// Try local direct-file unlocking (from an explicit `.pub` sibling) or a matching
/// deterministic `SSH_AUTH_SOCK` agent. Returns `Ok(None)` when neither holds the
/// source key so provisioning can wait for remote participation; load failures on a
/// matching local private file propagate instead of silently waiting.
pub(crate) fn try_local(
    source: &PublicKey,
    public_path: Option<&Path>,
    session: &Session,
) -> Result<Option<Signer>> {
    session.check()?;
    validate_user_public(source, "source key")?;
    let env_socket = env_agent_socket();
    let files: Vec<PathBuf> = public_path
        .filter(|p| p.to_str().is_some_and(|s| s.ends_with(".pub")))
        .map(std::path::absolute)
        .transpose()?
        .into_iter()
        .collect();
    if let Some(key) = load_local_key(&files, source)? {
        return Signer::open_key(key, env_socket.as_deref(), source, session).map(Some);
    }
    if supports_agent_derivation(source)
        && let Some(socket) = env_socket.as_deref()
        && let Ok((client, identities)) = connect_matching_agent(socket, source, session)
    {
        return Ok(Some(Signer::from_agent(client, identities)));
    }
    Ok(None)
}

/// Fixed OpenSSH default key paths under `$HOME/.ssh/` (never scans directories).
pub(super) fn default_identity_files() -> Vec<PathBuf> {
    let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
        return Vec::new();
    };
    let home = PathBuf::from(home);
    if !home.is_absolute() {
        return Vec::new();
    }
    ["id_ecdsa", "id_ed25519", "id_rsa"]
        .into_iter()
        .map(|name| home.join(".ssh").join(name))
        .collect()
}

fn connect_matching_agent(
    socket: &Path,
    source: &PublicKey,
    session: &Session,
) -> Result<(Client, Vec<PublicKey>)> {
    let mut client = Client::connect(socket)?;
    client.cancel_on(session);
    let identities = client.list_all_identities()?;
    if identities
        .iter()
        .any(|key| key.key_data() == source.key_data())
    {
        Ok((client, identities))
    } else {
        Err("sender agent does not hold matching key".into())
    }
}

/// Load a bounded, owner-only local OpenSSH private key file whose embedded public key
/// matches `source` (resolving `.pub` IdentityFile entries to their private sibling).
fn load_local_key(paths: &[PathBuf], source: &PublicKey) -> Result<Option<PrivateKey>> {
    let mut seen = std::collections::BTreeSet::new();
    for path in paths {
        let candidate = path
            .to_str()
            .and_then(|s| s.strip_suffix(".pub"))
            .map(PathBuf::from)
            .unwrap_or_else(|| path.clone());
        if !seen.insert(candidate.clone()) {
            continue;
        }
        let Ok(path) = runtime_file(&candidate, true) else {
            continue;
        };
        if std::fs::metadata(&path)?.len() > wrapping::MAX_KEY_SIZE as u64 {
            continue;
        }
        let Ok(bytes) = wrapping::read_bounded(std::fs::File::open(&path)?, wrapping::MAX_KEY_SIZE)
        else {
            continue;
        };
        if let Ok(key) = PrivateKey::from_openssh(&bytes)
            && key.public_key().key_data() == source.key_data()
        {
            return Ok(Some(key));
        }
    }
    Ok(None)
}
impl SourceAgent for Signer {
    fn identities(&mut self) -> Result<Vec<PublicKey>> {
        match self {
            Self::Direct(key) => Ok(vec![key.public_key().clone()]),
            Self::Agent {
                client,
                cached_identities,
            } => match cached_identities.take() {
                Some(identities) => Ok(identities),
                None => client.list_all_identities(),
            },
        }
    }
    fn sign(&mut self, source: &PublicKey, challenge: &[u8]) -> Result<Signature> {
        match self {
            Self::Direct(key) => {
                if key.public_key().key_data() != source.key_data() {
                    return Err("direct sender key does not match requested source key".into());
                }
                wrapping::sign_private_key(key, challenge)
            }
            Self::Agent { client, .. } => client.sign(source, challenge),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        credentials::derivation::PublishRequest,
        runtime::{protocol::SigningBudget, ssh_wire::take, supervision},
        server::config::executable,
    };
    use ssh_key::Algorithm;
    use std::{fs, os::unix::fs::PermissionsExt, process::Stdio};
    #[test]
    fn direct_file_unlock_supports_p384_and_ed25519_and_refuses_headless_encrypted_and_p384_agent_fallback()
     {
        // Native keygen children must never inherit the account's real HOME/XDG.
        if std::env::var_os("PORTER_BOOTSTRAP_TEST_CHILD").is_none() {
            let home = tempfile::tempdir().unwrap();
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap())
                .env("HOME", home.path())
                .env("PORTER_BOOTSTRAP_TEST_CHILD", "1")
                .env("TMPDIR", std::env::temp_dir())
                .current_dir(home.path())
                .args([
                    "--exact",
                    "cli::client::signing::tests::direct_file_unlock_supports_p384_and_ed25519_and_refuses_headless_encrypted_and_p384_agent_fallback",
                    "--nocapture",
                ]);
            for name in [
                "XDG_DATA_HOME",
                "XDG_CONFIG_HOME",
                "XDG_CACHE_HOME",
                "XDG_STATE_HOME",
                "XDG_RUNTIME_DIR",
                "XDG_DATA_DIRS",
                "XDG_CONFIG_DIRS",
            ] {
                command.env(name, home.path().join(name));
            }
            use std::os::unix::process::CommandExt;
            unsafe {
                command.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            assert!(command.status().unwrap().success());
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let session = Session::new().unwrap();
        for (name, algorithm) in [
            ("ed25519 key", Algorithm::Ed25519),
            (
                "p384 key",
                Algorithm::Ecdsa {
                    curve: ssh_key::EcdsaCurve::NistP384,
                },
            ),
        ] {
            let path = home.path().join(name);
            let source = PrivateKey::random(&mut wrapping::os_rng(), algorithm).unwrap();
            fs::write(
                &path,
                source
                    .to_openssh(ssh_key::LineEnding::LF)
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let mut signer = Signer::open_with(
                std::slice::from_ref(&path),
                None,
                None,
                source.public_key(),
                &session,
            )
            .unwrap();
            let metadata = wrapping::Metadata::generate(source.public_key()).unwrap();
            let request = PublishRequest::new(
                source.public_key().clone(),
                metadata,
                crate::credentials::derivation::Approval::new(
                    "/receiver/repo",
                    "git@forge.example:org/repo",
                    "refs/heads/work/test",
                    &"a".repeat(40),
                    "ff",
                    "",
                )
                .unwrap(),
            )
            .unwrap();
            let mut budget = SigningBudget::default();
            let response = request.sign(&mut budget, &mut signer).unwrap();
            let mut split = response.as_slice();
            let unlock_wire = take(&mut split).unwrap();
            request.current.identity(unlock_wire).unwrap();
            request.identity(&response).unwrap();
            assert!(request.sign(&mut budget, &mut signer).is_err());

            // IdentityFile pointing at the `.pub` file resolves to its private sibling.
            let pub_path = path.with_extension("pub");
            fs::write(&pub_path, source.public_key().to_openssh().unwrap()).unwrap();
            assert_eq!(
                load_local_key(std::slice::from_ref(&pub_path), source.public_key())
                    .unwrap()
                    .map(|k| k.public_key().key_data().clone()),
                Some(source.public_key().key_data().clone())
            );

            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                load_local_key(std::slice::from_ref(&path), source.public_key())
                    .unwrap()
                    .is_none()
            );
        }

        // P-384 with no local file must explicitly refuse ssh-agent fallback.
        let p384_only = PrivateKey::random(
            &mut wrapping::os_rng(),
            Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP384,
            },
        )
        .unwrap();
        let err = match Signer::open_with(
            &[],
            Some(Path::new("/nonexistent-agent")),
            None,
            p384_only.public_key(),
            &session,
        ) {
            Ok(_) => panic!("P-384 must not fall back to ssh-agent"),
            Err(error) => error,
        };
        assert!(err.to_string().contains("P-384"), "{err}");

        // Encrypted P-384 local key files must fail clearly without prompting on /dev/tty.
        let encrypted = home.path().join("encrypted");
        let mut generate = supervision::command(executable("ssh-keygen").unwrap());
        generate
            .args([
                "-q",
                "-t",
                "ecdsa",
                "-b",
                "384",
                "-N",
                "fixture passphrase",
                "-f",
            ])
            .arg(&encrypted)
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        assert!(session.run(generate, true).unwrap().0.success());
        let public = wrapping::read_public(&encrypted.with_extension("pub")).unwrap();
        let failure = match Signer::open_with(
            std::slice::from_ref(&encrypted),
            None,
            None,
            &public,
            &session,
        ) {
            Ok(_) => panic!("encrypted P-384 key loading unexpectedly succeeded"),
            Err(error) => error,
        };
        assert!(failure.to_string().contains("unencrypted"), "{failure}");
        // `try_local` must propagate load failures on a matching encrypted sibling
        // rather than treating the key as absent.
        let local_err = match try_local(&public, Some(&encrypted.with_extension("pub")), &session) {
            Ok(_) => panic!("try_local must not silently ignore encrypted local sibling"),
            Err(error) => error,
        };
        assert!(local_err.to_string().contains("unencrypted"), "{local_err}");
    }
}
