//! Client-side tracking for a confirmed SSH endpoint.
//! @ref LLP 0002#client-git-configuration
use super::Repository;
use crate::{
    Result,
    runtime::{protocol::DeadlineIo, supervision::Session},
};
use std::collections::BTreeSet;
use std::{
    io::{Read, Write},
    process::Stdio,
    time::Duration,
};

fn capture<'a>(pattern: &str, reference: &'a str) -> Option<&'a str> {
    if let Some((prefix, suffix)) = pattern.split_once('*') {
        reference.strip_prefix(prefix)?.strip_suffix(suffix)
    } else {
        (pattern == reference).then_some("")
    }
}

fn destinations<'a>(
    specs: impl Iterator<Item = &'a str>,
    reference: &str,
    shadowed: bool,
) -> BTreeSet<String> {
    let branch = reference
        .strip_prefix("refs/heads/")
        .expect("branch source");
    let heads = reference.strip_prefix("refs/").unwrap();
    let mut refs = BTreeSet::new();
    for spec in specs {
        if let Some(excluded) = spec.strip_prefix('^') {
            if capture(excluded, reference).is_some() {
                return BTreeSet::new();
            }
            continue;
        }
        let Some((src, dst)) = spec.trim_start_matches('+').split_once(':') else {
            continue;
        };
        // Never let a mirror refspec bypass fast-forward or worktree checks.
        // Git expands exact positive sources only. A tag or refs/<name>
        // wins over refs/heads/<name> when resolving a short source.
        let shorthand = src == heads
            || (src == branch
                && !shadowed
                && src != "HEAD"
                && !(matches!(src.len(), 40 | 64) && src.bytes().all(|b| b.is_ascii_hexdigit())));
        if let Some(value) = capture(src, reference).or_else(|| shorthand.then_some(""))
            && dst.starts_with("refs/remotes/")
            && src.contains('*') == dst.contains('*')
        {
            refs.insert(dst.replacen('*', value, 1));
        }
    }
    refs
}

pub(super) fn update(
    repo: &Repository,
    names: &[String],
    reference: &str,
    shadowed: bool,
    oid: &str,
    session: &Session,
) -> Result<()> {
    let mut refs = BTreeSet::new();
    for name in names {
        let output = repo
            .command()
            .args([
                "config",
                "--null",
                "--get-all",
                &format!("remote.{name}.fetch"),
            ])
            .output()?;
        if output.status.code() == Some(1) {
            continue;
        }
        if !output.status.success() {
            return Err(format!("cannot read fetch refspecs for {name}").into());
        }
        refs.extend(destinations(
            std::str::from_utf8(&output.stdout)?.split_terminator('\0'),
            reference,
            shadowed,
        ));
    }
    if refs.is_empty() {
        return Ok(());
    }
    transaction(repo, &refs, oid, session)
}

// Prepare one transaction, then check for symbolic destinations while Git
// holds the locks. --no-deref alone would replace an alias with a direct ref.
fn transaction(
    repo: &Repository,
    refs: &BTreeSet<String>,
    oid: &str,
    session: &Session,
) -> Result<()> {
    let mut command = repo.command();
    command
        .env("GIT_NO_LAZY_FETCH", "1")
        .args([
            "update-ref",
            "--stdin",
            "-z",
            "--no-deref",
            "-m",
            "git receive",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let timeout = Duration::from_secs(30);
    let session = &session.bounded(timeout)?;
    let mut child = session.spawn(command)?;
    let mut input = DeadlineIo::new(
        child.stdin.take().ok_or("missing transaction input")?,
        timeout,
    );
    let mut output = DeadlineIo::new(
        child.stdout.take().ok_or("missing transaction output")?,
        timeout,
    );
    input.cancel_on(session);
    output.cancel_on(session);
    input.write_all(b"start\0")?;
    for dst in refs {
        write!(input, "update {dst}\0{oid}\0\0")?;
    }
    input.write_all(b"prepare\0")?;
    const PREPARED: &[u8] = b"start: ok\nprepare: ok\n";
    let mut response = [0; PREPARED.len()];
    if output.read_exact(&mut response).is_err() || response != PREPARED {
        return Err("Git could not prepare the tracking transaction".into());
    }
    for dst in refs {
        let status = repo
            .command()
            .args(["symbolic-ref", "--quiet", "--no-recurse", dst])
            .output()?
            .status;
        if status.code() != Some(1) {
            input.write_all(b"abort\0")?;
            drop(input);
            child.wait()?;
            return Err(format!("cannot safely update {dst} as a direct ref").into());
        }
    }
    input.write_all(b"commit\0")?;
    drop(input);
    if !child.wait()?.success() {
        return Err("Git could not commit the tracking transaction".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_positive_sources_expand_short_names() {
        let specs = [
            "+main:refs/remotes/short/topic",
            "heads/main:refs/remotes/heads/topic",
            "^main",
        ];
        assert_eq!(
            destinations(specs.into_iter(), "refs/heads/main", false),
            BTreeSet::from([
                "refs/remotes/short/topic".into(),
                "refs/remotes/heads/topic".into()
            ])
        );
        assert_eq!(
            destinations(specs.into_iter(), "refs/heads/main", true),
            BTreeSet::from(["refs/remotes/heads/topic".into()])
        );
    }

    #[test]
    fn maps_only_tracking_destinations_and_honors_exclusions() {
        let specs = [
            "+refs/heads/*:refs/remotes/origin/*",
            "refs/heads/team/*-fix:refs/remotes/review/*",
            "refs/heads/team/a-fix:refs/remotes/exact/topic",
            "refs/heads/*:refs/heads/*",
            "refs/heads/*:refs/tags/*",
            "^refs/heads/private/*",
        ];
        assert_eq!(
            destinations(specs.into_iter(), "refs/heads/team/a-fix", false),
            BTreeSet::from([
                "refs/remotes/origin/team/a-fix".into(),
                "refs/remotes/review/a".into(),
                "refs/remotes/exact/topic".into()
            ])
        );
        assert!(destinations(specs.into_iter(), "refs/heads/private/a", false).is_empty());
    }
}
