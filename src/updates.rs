//! Opt-in public release checks. Only the configured owner/name goes to GitHub.
use std::os::windows::process::CommandExt;
use std::sync::mpsc::{self, Receiver};
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub fn valid(repo: &str) -> bool {
    let Some((user, name)) = repo.split_once('/') else {
        return false;
    };
    !user.is_empty()
        && user.len() <= 39
        && !user.starts_with('-')
        && !user.ends_with('-')
        && user.bytes().all(|v| v.is_ascii_alphanumeric() || v == b'-')
        && !name.is_empty()
        && name.len() <= 100
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"-._".contains(&v))
}
fn version(s: &str) -> Option<[u32; 3]> {
    let nums = s
        .strip_prefix('v')
        .unwrap_or(s)
        .split('.')
        .map(|n| {
            if n.is_empty() || !n.bytes().all(|v| v.is_ascii_digit()) {
                None
            } else {
                n.parse().ok()
            }
        })
        .collect::<Option<Vec<_>>>()?;
    nums.try_into().ok()
}
#[derive(Clone)]
pub enum Status {
    Checking,
    Latest,
    New(String),
    Failed,
}
#[derive(Default)]
pub struct Check {
    pending: Option<Receiver<Status>>,
    pub repo: String,
    pub status: Option<Status>,
}
fn request(repo: &str) -> Option<Status> {
    if !valid(repo) {
        return None;
    }
    let exe = std::path::PathBuf::from(std::env::var_os("SystemRoot")?)
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let out=std::process::Command::new(exe).creation_flags(0x08000000)
        .args(["-NoProfile","-NonInteractive","-Command",r#"
        $ErrorActionPreference='Stop'
        $uri='https://api.github.com/repos/'+$env:NETGATE_PUBLIC_REPO+'/releases/latest'
        $r=Invoke-RestMethod -Uri $uri -UserAgent 'NetGate-Update' -Headers @{Accept='application/vnd.github+json'} -TimeoutSec 10 -MaximumRedirection 0
        if ($r.draft -or $r.prerelease) {exit 1}
        [Console]::Write($r.tag_name)
        "#]).env("NETGATE_PUBLIC_REPO",repo).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let tag = std::str::from_utf8(&out.stdout).ok()?.trim();
    Some(if version(tag)? > version(VERSION)? {
        Status::New(tag.into())
    } else {
        Status::Latest
    })
}
impl Check {
    pub fn start(&mut self, repo: &str, ctx: &eframe::egui::Context) {
        if !valid(repo) || self.pending.is_some() {
            return;
        }
        self.repo = repo.to_owned();
        self.status = Some(Status::Checking);
        let (tx, rx) = mpsc::channel();
        self.pending = Some(rx);
        let repo = self.repo.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(request(&repo).unwrap_or(Status::Failed));
            ctx.request_repaint();
        });
    }
    pub fn poll(&mut self) -> bool {
        if let Some(Ok(result)) = self.pending.as_ref().map(|rx| rx.try_recv()) {
            self.pending = None;
            let notify = matches!(result, Status::New(_));
            self.status = Some(result);
            return notify;
        }
        false
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "Contacts GitHub for a public upstream project's latest stable tag"]
    fn public_release_endpoint() {
        let status = request("rust-lang/rust").expect("GitHub Releases unavailable");
        assert!(matches!(status, Status::New(_) | Status::Latest));
    }
    #[test]
    fn versions_and_fixed_origin() {
        assert!(valid("some-user/NetGate"));
        for bad in [
            "",
            "a/b/c",
            "https://github.com/test",
            "user/..",
            "foo/name?",
            "a/b;exit",
            "foo/a#v",
        ] {
            assert!(!valid(bad));
        }
        assert!(version("v1.10.0").unwrap() > version("1.9.9").unwrap());
        assert_eq!(version("v1.0.0-beta"), None);
        assert_eq!(version("1.0.1.0"), None);
        assert!(version(VERSION).is_some());
    }
}
