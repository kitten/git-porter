//! Compiled sender SSH role: negotiation, signing and native Git byte transport.
//! @ref LLP 0001#framing
use crate::{
    Result,
    runtime::protocol::{Budget, DeadlineIo, Kind},
};
use std::{path::Path, process::Stdio, time::Duration};
fn exchange_hello(
    input: &mut impl std::io::Read,
    output: &mut impl std::io::Write,
    capability: &[u8],
    incoming: &mut Budget,
    outgoing: &mut Budget,
) -> Result<Vec<u8>> {
    (|| -> Result<_> {
        outgoing.write(output, Kind::Hello, capability)?;
        incoming.expect(input, Kind::Hello)
    })()
    .map_err(|e| format!("receiver negotiation failed: {e}").into())
}

fn save_push_result(report: &crate::runtime::push_result::Report) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    report.pin(
        &std::env::var("GIT_PORTER_CLIENT_REF")?,
        &std::env::var("GIT_PORTER_CLIENT_SHA")?,
    )?;
    let path = std::env::var_os("GIT_PORTER_RESULT_FILE")
        .ok_or("missing private push-result destination")?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&report.encode()?)?;
    file.sync_all()?;
    Ok(())
}
fn control(input: &mut impl std::io::Read, budget: &mut Budget, expected: Kind) -> Result<Vec<u8>> {
    let frame = budget.read(input)?;
    if frame.0 == Kind::Result {
        save_push_result(&crate::runtime::push_result::Report::parse(&frame.1)?)?;
        return Err(crate::runtime::push_result::Reported.into());
    }
    budget.require(frame, expected)
}
pub(crate) fn run() -> Result<()> {
    let arguments = std::env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| "Git transport arguments must be UTF-8")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let destination = std::env::var("GIT_PORTER_CLIENT_DESTINATION")?;
    let command = arguments.last().ok_or("missing Git transport command")?;
    let operation = if command.starts_with("git-upload-pack ") {
        "upload"
    } else if command.starts_with("git-receive-pack ") {
        "receive"
    } else {
        return Err("unsupported Git transport command".into());
    };
    let publication = operation == "receive"
        && std::env::var("GIT_PORTER_CLIENT_PUBLISH").is_ok_and(|s| s == "true");
    let reading =
        operation == "upload" && std::env::var("GIT_PORTER_CLIENT_READ").as_deref() == Ok("true");
    let mut signing = publication || reading;
    let capability = if reading {
        b"read-v2".as_slice()
    } else if publication {
        b"publish-v6".as_slice()
    } else {
        b"local-v1".as_slice()
    };
    let explicit = std::env::var("GIT_PORTER_CLIENT_PATH").unwrap_or_default();
    let origin = std::env::var("GIT_PORTER_CLIENT_ORIGIN").unwrap_or_default();
    let force = std::env::var("GIT_PORTER_CLIENT_MODE").as_deref() == Ok("force");
    let lease_mode = std::env::var("GIT_PORTER_CLIENT_MODE").as_deref() == Ok("lease");
    let lease = operation == "receive" && lease_mode;
    if !explicit.is_empty() && !publication && !reading && !force && !lease_mode {
        return native(&destination, &explicit, operation);
    }
    if publication || reading {
        crate::runtime::supervision::disable_core_dumps()?;
        // Reserve the operation before connecting, so malformed negotiation or
        // a reconnect cannot obtain a fresh signing allowance in another helper.
        let marker =
            std::env::var_os("GIT_PORTER_SIGN_BUDGET").ok_or("missing operation signing budget")?;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(marker)
            .map_err(|_| "publication negotiation already attempted for this send")?;
    }
    let session = crate::runtime::supervision::Session::new()?;
    let native_path = std::env::var("GIT_PORTER_NATIVE_PATH").unwrap_or_else(|_| explicit.clone());
    let native_command = if native_path.is_empty() {
        "false".into()
    } else {
        validate_path(&native_path)?;
        if reading {
            format!(
                "git-porter internal:read '{}' {}",
                native_path,
                crate::cli::ssh::quoted_path(Path::new(&std::env::var("GIT_PORTER_CLIENT_REF")?))
                    .to_string_lossy()
            )
        } else {
            format!("git-{operation}-pack '{native_path}'")
        }
    };
    let match_file = std::env::var_os("GIT_PORTER_MATCH_FILE")
        .filter(|_| operation == "upload" && explicit.is_empty());
    let suffix = if match_file.is_some() {
        crate::runtime::protocol::MATCH_REQUEST
    } else {
        ""
    };
    let routed_command = format!(
        "{}{native_command}{suffix}",
        crate::runtime::protocol::ROUTE_COMMAND
    );
    let mut command = crate::cli::ssh::command(&destination, &routed_command)?;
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
        input.cancel_on(&session);
        let output = child.stdin.take().ok_or("missing SSH input")?;
        let mut route = [0; crate::runtime::protocol::NATIVE_ROUTE.len()];
        let read = read_route_marker(&mut input, &mut route).map_err(|e| {
            format!("receiver did not identify its SSH route; no fallback attempted: {e}")
        })?;
        if read < route.len() {
            drop(output);
            drop(input);
            let status = if read == 0 {
                wait_for_exit(&mut child, Duration::from_secs(2))?
            } else {
                None
            };
            return Err(route_eof_error(read, status));
        }
        if route == crate::runtime::protocol::NATIVE_ROUTE {
            signing = false;
            record_route(b"native")?;
            if std::env::var("GIT_PORTER_ENDPOINT_PATHS").is_ok_and(|paths| paths.contains('\n')) {
                return Err("multiple remote paths match the contacted SSH endpoint; supply an explicit receiver path".into());
            }
            if native_path.is_empty() {
                return Err("ordinary SSH requires a checkout beneath sender HOME at the same relative path on the receiver, or an explicit user@host:path".into());
            }
            crate::runtime::relay::run(&session, input.into_inner(), output)?;
            return if child.wait()?.success() {
                Ok(())
            } else {
                Err("SSH Git transfer failed".into())
            };
        }
        if route != crate::runtime::protocol::PORTER_ROUTE {
            return Err("receiver returned an invalid SSH route; no fallback attempted".into());
        }
        record_route(b"porter")?;
        if explicit.is_empty()
            && let Ok(error) = std::env::var("GIT_PORTER_LOOKUP_ERROR")
            && !error.is_empty()
        {
            return Err(error.into());
        }

        let input = input.into_inner();
        let mut incoming = Budget::default();
        let mut outgoing = Budget::default();
        let (input, output) = {
            let mut reader = DeadlineIo::new(input, Duration::from_secs(30));
            let mut writer = DeadlineIo::new(output, Duration::from_secs(30));
            reader.cancel_on(&session);
            writer.cancel_on(&session);

            let hello = exchange_hello(
                &mut reader,
                &mut writer,
                capability,
                &mut incoming,
                &mut outgoing,
            )?;

            if publication && hello == b"publish-account-v3"
                || reading && hello == b"read-account-v1"
            {
                signing = false;
            } else if hello != capability {
                return Err("receiver does not support the requested capability".into());
            }
            let mut intent = format!("{operation}\0{explicit}\0{origin}");
            if reading {
                intent = format!(
                    "read-v1\0{explicit}\0{origin}\0{}",
                    std::env::var("GIT_PORTER_CLIENT_REF")?
                );
            }
            if force && !publication {
                intent.push_str("\0force-v1");
            }
            if publication || lease {
                intent.insert_str(0, "intent-v2\0");
                intent.push_str(&format!(
                    "\0{}\0{}\0{}\0{}",
                    std::env::var("GIT_PORTER_CLIENT_MODE")?,
                    std::env::var("GIT_PORTER_CLIENT_REF")?,
                    std::env::var("GIT_PORTER_CLIENT_SHA")?,
                    std::env::var("GIT_PORTER_CLIENT_LEASE").unwrap_or_default()
                ));
            }
            let paths = std::env::var("GIT_PORTER_ENDPOINT_PATHS").unwrap_or_default();
            let hint = match std::env::var("GIT_PORTER_CLIENT_HINT") {
                Ok(value) => value,
                Err(std::env::VarError::NotPresent) => String::new(),
                Err(error) => return Err(error.into()),
            };
            append_lookup(&mut intent, &paths, &hint)?;

            outgoing.write(&mut writer, Kind::Intent, intent.as_bytes())?;
            let resolved = control(&mut reader, &mut incoming, Kind::Resolved)?;

            let mut resolved_repository = None;
            if reading {
                let value: crate::runtime::push_result::Resolved =
                    serde_json::from_slice(&resolved)?;
                if value.version != 1
                    || value.publication
                    || value.signing && !signing
                    || !value.repository.starts_with('/')
                    || value.repository.len() > 4096
                    || value.repository.chars().any(char::is_control)
                {
                    return Err("invalid resolved read metadata".into());
                }
                signing = value.signing;
                resolved_repository = Some(value.repository);
            }
            if publication {
                let value: crate::runtime::push_result::Resolved =
                    serde_json::from_slice(&resolved)?;
                if value.version != 1
                    || !value.repository.starts_with('/')
                    || value.repository.len() > 4096
                    || value.repository.chars().any(char::is_control)
                    || value.signing && !value.publication
                    || value.signing != signing && value.publication
                {
                    return Err("invalid resolved publication metadata".into());
                }
                resolved_repository = Some(value.repository);
                if signing && !value.publication {
                    signing = false;
                }
            }
            if signing {
                let payload = control(&mut reader, &mut incoming, Kind::ApprovePublishV2)?;
                let request = crate::credentials::derivation::PublishRequest::parse(&payload)?;
                request.approval.matches_intent(
                    resolved_repository
                        .as_deref()
                        .ok_or("missing resolved repository")?,
                    &std::env::var("GIT_PORTER_CLIENT_REF")?,
                    &std::env::var("GIT_PORTER_CLIENT_SHA")?,
                    &std::env::var("GIT_PORTER_CLIENT_MODE")?,
                    &std::env::var("GIT_PORTER_CLIENT_LEASE").unwrap_or_default(),
                )?;
                let response = (|| -> Result<_> {
                    outgoing.write(&mut writer, Kind::Signing, b"")?;
                    reader.pause()?;
                    writer.pause()?;
                    let mut signer = super::signing::Signer::open(
                        &destination,
                        &request.current.source,
                        &session,
                    )?;
                    let response = request.sign(
                        &mut crate::runtime::protocol::SigningBudget::default(),
                        &mut signer,
                    )?;
                    drop(signer);
                    session.check()?;
                    Ok(response)
                })();
                reader.resume();
                writer.resume();
                let response = match response {
                    Ok(response) => response,
                    Err(error) => {
                        crate::cli::report_error(
                            if reading { "git-receive" } else { "git-send" },
                            &error,
                        );
                        outgoing.write(&mut writer, Kind::Error, b"signer-refused-v1")?;
                        return control(&mut reader, &mut incoming, Kind::Result)
                            .and_then(|_| Err("receiver did not report sender refusal".into()));
                    }
                };
                outgoing.write(&mut writer, Kind::SigningDone, b"")?;

                outgoing.write(&mut writer, Kind::Signature, &response)?;
            }
            // Origin authentication is receiver work, not a stalled control peer.
            let ready = if reading {
                wait_ready(&mut reader, &mut incoming, Duration::from_secs(1200))?
            } else if publication {
                wait_ready(&mut reader, &mut incoming, Duration::from_secs(150))?
            } else {
                control(&mut reader, &mut incoming, Kind::Ready)?
            };

            if let Some(file) = match_file
                && ready == crate::runtime::protocol::MATCH_READY
            {
                std::fs::File::create_new(file)?;
            } else if !ready.is_empty() {
                return Err("expected READY".into());
            }
            incoming.close();
            outgoing.close();
            (reader.into_inner(), writer.into_inner())
        };
        session.check()?;
        if publication {
            let report = crate::runtime::relay::framed(&session, input, output)?;
            save_push_result(&report)?;
            let remote_ok = child.wait()?.success();
            if !report.successful() || !remote_ok {
                return Err(crate::runtime::push_result::Reported.into());
            }
            return Ok(());
        }
        crate::runtime::relay::run(&session, input, output)?;
        if !child.wait()?.success() {
            return Err("receiver transfer failed; check the Git/SSH diagnostics above".into());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        if publication
            && signing
            && !std::env::var_os("GIT_PORTER_RESULT_FILE").is_some_and(|p| Path::new(&p).is_file())
        {
            eprintln!(
                "No confirmed publication result is available. If the receiver accepted the commit, inspect origin before retrying."
            );
        }
    }
    if reading {
        result.map_err(|error| format!("{error}. Automatic refresh needs a compatible receiver, a permitted upstream and working upstream credentials. Use git receive --local-only to read existing refs without refreshing").into())
    } else {
        result
    }
}

fn read_route_marker(input: &mut impl std::io::Read, route: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < route.len() {
        match input.read(&mut route[filled..]) {
            Ok(0) => return Ok(filled),
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn wait_for_exit(
    child: &mut crate::runtime::supervision::OwnedChild,
    limit: Duration,
) -> Result<Option<std::process::ExitStatus>> {
    let deadline = std::time::Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        child.check()?;
        if std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn route_eof_error(
    bytes_read: usize,
    status: Option<std::process::ExitStatus>,
) -> Box<dyn std::error::Error> {
    use std::os::unix::process::ExitStatusExt;
    if bytes_read == 0
        && let Some(status) = status
        && !status.success()
    {
        if let Some(code) = status.code() {
            return format!(
                "SSH transport failed before route identification (exit {code}); inspect SSH diagnostics above"
            )
            .into();
        }
        if let Some(signal) = status.signal() {
            return format!(
                "SSH transport failed before route identification (signal {signal}); inspect SSH diagnostics above"
            )
            .into();
        }
        return "SSH transport failed before route identification; inspect SSH diagnostics above"
            .into();
    }
    "receiver did not identify its SSH route; no fallback attempted: failed to fill whole buffer"
        .into()
}

fn wait_ready<T: std::io::Read + std::os::fd::AsRawFd>(
    reader: &mut DeadlineIo<T>,
    incoming: &mut Budget,
    allowance: Duration,
) -> Result<Vec<u8>> {
    reader.reset(allowance);
    control(reader, incoming, Kind::Ready)
}

// Preserve complete endpoint sets (including ambiguity); hints are only an optimization.
fn append_lookup(intent: &mut String, paths: &str, hint: &str) -> Result<()> {
    for path in paths.split('\n').filter(|_| !paths.is_empty()) {
        validate_path(path)?;
    }
    if !hint.is_empty() {
        crate::runtime::protocol::relative_hint(hint)?;
    }
    for (tag, value) in [("\0endpoint-paths-v1\0", paths), ("\0path-hint-v1\0", hint)] {
        if !value.is_empty()
            && intent.len() + tag.len() + value.len() + 2 <= crate::runtime::protocol::MAX_FRAME
        {
            intent.push_str(tag);
            intent.push_str(value);
        }
    }
    Ok(())
}

pub(crate) fn is_role(argv0: &Path) -> bool {
    argv0.file_name().is_some_and(|s| s == "client-ssh")
}

pub(crate) fn validate_path(value: &str) -> Result<()> {
    crate::server::access::repository_path(value).map_err(|_| {
        "explicit paths require an ordinary home-relative or absolute repository path".into()
    })
}

// Retain explicit native reads/local-only writes, including git-shell endpoints.
fn native(host: &str, repository: &str, operation: &str) -> Result<()> {
    validate_path(repository)?;
    let remote = format!("git-{operation}-pack '{repository}'");
    let command = crate::cli::ssh::command(host, &remote)?;
    let session = crate::runtime::supervision::Session::new()?;
    if session.run(command, false)?.0.success() {
        Ok(())
    } else {
        Err("SSH transport failed".into())
    }
}

pub(super) fn is_native_route(path: &Path) -> Result<bool> {
    match std::fs::read(path) {
        Ok(bytes) if bytes == b"native" => Ok(true),
        Ok(bytes) if bytes == b"porter" => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
        _ => Err("invalid private SSH route record".into()),
    }
}
fn record_route(route: &[u8]) -> Result<()> {
    use std::io::Write;
    let Some(path) = std::env::var_os("GIT_PORTER_ROUTE_FILE") else {
        return Ok(());
    };
    let path = Path::new(&path);
    let mut temporary =
        tempfile::NamedTempFile::new_in(path.parent().ok_or("route record has no directory")?)?;
    temporary.write_all(route)?;
    temporary.as_file().sync_all()?;
    match temporary.persist_noclobber(path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            if std::fs::read(path)? == route {
                Ok(())
            } else {
                Err("SSH route changed during this operation; no fallback attempted".into())
            }
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod hello_tests {
    use super::*;
    #[test]
    fn ready_wait_allows_slow_origin_beyond_setup_deadline() {
        use std::os::unix::net::UnixStream;
        let (receiver, mut forwarder) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            // Model receiver origin pre-authentication, with no network messages yet.
            std::thread::sleep(Duration::from_millis(150));
            Budget::default()
                .write(&mut forwarder, Kind::Ready, b"")
                .unwrap();
        });
        let mut reader = DeadlineIo::new(receiver, Duration::from_millis(50));
        assert!(
            wait_ready(
                &mut reader,
                &mut Budget::default(),
                Duration::from_millis(500)
            )
            .unwrap()
            .is_empty()
        );
        worker.join().unwrap();
    }
    struct ClosedReceiver;
    impl std::io::Write for ClosedReceiver {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn receiver_exit_before_hello_write_reports_negotiation_failure_as_eof() {
        for early_close in [true, false] {
            let mut input = std::io::empty();
            let mut incoming = Budget::default();
            let mut outgoing = Budget::default();
            let error = if early_close {
                exchange_hello(
                    &mut input,
                    &mut ClosedReceiver,
                    b"publish-v3",
                    &mut incoming,
                    &mut outgoing,
                )
            } else {
                exchange_hello(
                    &mut input,
                    &mut Vec::new(),
                    b"publish-v3",
                    &mut incoming,
                    &mut outgoing,
                )
            }
            .unwrap_err()
            .to_string();
            assert!(error.starts_with("receiver negotiation failed:"), "{error}");
            for speculative_hint in ["upgrade", "porter.", "key:create", "ssh-add"] {
                assert!(!error.contains(speculative_hint), "{error}");
            }
        }
    }

    #[test]
    fn route_marker_reads_exact_length_and_classifies_early_ssh_exit() {
        use std::os::unix::process::ExitStatusExt;

        struct Chunked<'a>(&'a [&'a [u8]]);
        impl std::io::Read for Chunked<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let Some((head, tail)) = self.0.split_first() else {
                    return Ok(0);
                };
                self.0 = tail;
                let n = buf.len().min(head.len());
                buf[..n].copy_from_slice(&head[..n]);
                Ok(n)
            }
        }

        let marker = crate::runtime::protocol::NATIVE_ROUTE;
        let mut buf = [0; crate::runtime::protocol::NATIVE_ROUTE.len()];
        let mut stream = Chunked(&[&marker[..5], &marker[5..], b"extra-git-bytes"]);
        assert_eq!(
            read_route_marker(&mut stream, &mut buf).unwrap(),
            marker.len()
        );
        assert_eq!(&buf, marker);
        assert_eq!(stream.0, &[b"extra-git-bytes".as_slice()]);

        let mut empty = std::io::empty();
        assert_eq!(read_route_marker(&mut empty, &mut buf).unwrap(), 0);

        let mut partial = std::io::Cursor::new(&marker[..10]);
        assert_eq!(read_route_marker(&mut partial, &mut buf).unwrap(), 10);

        let transport_255 =
            route_eof_error(0, Some(std::process::ExitStatus::from_raw(255 << 8))).to_string();
        assert_eq!(
            transport_255,
            "SSH transport failed before route identification (exit 255); inspect SSH diagnostics above"
        );
        let transport_1 =
            route_eof_error(0, Some(std::process::ExitStatus::from_raw(1 << 8))).to_string();
        assert_eq!(
            transport_1,
            "SSH transport failed before route identification (exit 1); inspect SSH diagnostics above"
        );
        let transport_sig =
            route_eof_error(0, Some(std::process::ExitStatus::from_raw(15))).to_string();
        assert_eq!(
            transport_sig,
            "SSH transport failed before route identification (signal 15); inspect SSH diagnostics above"
        );
        for (bytes, status) in [
            (0, Some(std::process::ExitStatus::from_raw(0))),
            (0, None),
            (10, Some(std::process::ExitStatus::from_raw(255 << 8))),
            (10, Some(std::process::ExitStatus::from_raw(0))),
        ] {
            let error = route_eof_error(bytes, status).to_string();
            assert_eq!(
                error,
                "receiver did not identify its SSH route; no fallback attempted: failed to fill whole buffer"
            );
        }
    }
}

#[cfg(test)]
mod lookup_budget_tests {
    use super::*;

    #[test]
    fn combined_lookup_fields_fit_the_wire_frame_without_losing_endpoints() {
        let required = format!("upload\0\0{}", "i".repeat(7866));
        let paths = format!("{}\n{}", "a".repeat(3899), "b".repeat(3899));
        let hint = "h".repeat(807);
        let mut intent = required.clone();
        append_lookup(&mut intent, &paths, &hint).unwrap();
        assert_eq!(intent, format!("{required}\0endpoint-paths-v1\0{paths}"));
        let mut wire = Vec::new();
        Budget::default()
            .write(&mut wire, Kind::Intent, intent.as_bytes())
            .unwrap();
        assert_eq!(
            Budget::default()
                .expect(&mut wire.as_slice(), Kind::Intent)
                .unwrap(),
            intent.as_bytes()
        );
    }

    #[test]
    fn oversized_endpoint_set_is_omitted_whole_and_exact_frame_boundary_fits() {
        let paths = "a\nb";
        let tag = "\0endpoint-paths-v1\0";
        let base = "i".repeat(crate::runtime::protocol::MAX_FRAME - 2 - tag.len() - paths.len());
        let mut exact = base.clone();
        append_lookup(&mut exact, paths, "hint").unwrap();
        assert_eq!(exact.len() + 2, crate::runtime::protocol::MAX_FRAME);
        assert!(exact.ends_with(paths));
        let mut over = format!("{base}i");
        let required = over.clone();
        append_lookup(&mut over, paths, "").unwrap();
        assert_eq!(over, required);
    }
}
