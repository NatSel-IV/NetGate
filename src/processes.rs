//! Process identity includes creation time, since Windows recycles PIDs.
use crate::{
    discovery::Candidate,
    model::{base_name, classify, norm_path, Source, Tier},
};
use std::{
    collections::{BTreeMap, HashMap},
    mem::size_of,
    sync::mpsc,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE},
    System::{Diagnostics::ToolHelp::*, Threading::*},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct Instance {
    pub pid: u32,
    pub born: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    pub id: Instance,
    pub parent: u32,
    pub path: String,
    pub tcp: u32,
    pub local: u32,
}
pub fn identify(pid: u32) -> Option<(String, Instance)> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut a = FILETIME::default();
        let mut b = a;
        let mut c = a;
        let mut d = a;
        let mut buf = [0u16; 1024];
        let mut n = buf.len() as u32;
        let ok = GetProcessTimes(h, &mut a, &mut b, &mut c, &mut d) != 0
            && QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) != 0;
        CloseHandle(h);
        let born = ((a.dwHighDateTime as u64) << 32) | a.dwLowDateTime as u64;
        ok.then(|| {
            (
                norm_path(&String::from_utf16_lossy(&buf[..n as usize])),
                Instance { pid, born },
            )
        })
    }
}
pub fn snapshot() -> Option<Vec<Process>> {
    let mut list = Vec::new();
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut row = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = Process32FirstW(h, &mut row);
        while ok != 0 {
            if let Some((path, id)) = identify(row.th32ProcessID) {
                list.push(Process {
                    id,
                    parent: row.th32ParentProcessID,
                    path,
                    tcp: 0,
                    local: 0,
                });
            }
            ok = Process32NextW(h, &mut row);
        }
        CloseHandle(h);
    }
    if list.is_empty() {
        return None;
    }
    let counts = crate::traffic::connection_counts();
    for p in &mut list {
        (p.tcp, p.local) = counts.get(&p.id.pid).copied().unwrap_or_default();
    }
    list.sort_by_key(|p| p.id);
    Some(list)
}
pub fn watch(ctx: eframe::egui::Context) -> mpsc::Receiver<Vec<Process>> {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || loop {
        if let Some(items) = snapshot() {
            if tx.send(items).is_err() {
                break;
            }
            ctx.request_repaint();
        }
        std::thread::sleep(Duration::from_millis(1100));
    });
    rx
}

#[derive(Default, Debug)]
pub struct Groups {
    pub items: HashMap<String, Vec<Process>>,
    pub dirs: HashMap<String, String>,
    pub aliases: HashMap<String, String>,
}
fn dedicated_dir(app: &Candidate) -> Option<String> {
    let path = norm_path(&app.path);
    if app.source != Source::Registry
        || classify(&path, app.publisher.as_deref(), "") != Tier::Normal
    {
        return None;
    }
    let dir = app
        .install
        .as_deref()
        .map(norm_path)
        .filter(|s| !s.is_empty())
        .or_else(|| path.rsplit_once('\\').map(|(d, _)| d.to_string()))?;
    let dir = dir.trim_end_matches('\\');
    if !path.starts_with(&format!("{dir}\\"))
        || dir.len() < 5
        || !dir.as_bytes().get(1).is_some_and(|v| *v == b':')
    {
        return None;
    }
    let leaf = base_name(dir);
    let exe = base_name(&path).trim_end_matches(".exe");
    if matches!(
        leaf,
        "users"
            | "public"
            | "windows"
            | "downloads"
            | "desktop"
            | "program files"
            | "program files (x86)"
            | "应用"
            | "软件"
            | "programs"
            | "bin"
            | "temp"
            | "apps"
            | "appdata"
            | "local"
            | "roaming"
    ) {
        return None;
    }
    let explicit = app.install.as_deref().is_some_and(|v| !v.is_empty());
    if !(leaf == exe
        || leaf == app.name.to_lowercase()
        || (explicit && dir.matches('\\').count() >= 2))
    {
        return None;
    }
    Some(format!("{dir}\\"))
}
impl Groups {
    pub fn build(apps: &[Candidate], procs: &[Process]) -> Self {
        let mut result = Self::default();
        let mut by_dir = BTreeMap::new();
        for app in apps {
            if let Some(dir) = dedicated_dir(app) {
                let root = norm_path(&app.path);
                by_dir
                    .entry(dir)
                    .and_modify(|r: &mut String| {
                        if r != &root {
                            r.clear()
                        }
                    })
                    .or_insert(root);
            }
        }
        for (dir, root) in by_dir {
            if !root.is_empty() {
                result.dirs.insert(root, dir);
            }
        }
        let home = |path: &str| {
            result
                .dirs
                .iter()
                .filter(|(_, dir)| path.starts_with(dir.as_str()))
                .max_by_key(|(_, d)| d.len())
                .map(|(root, _)| root.clone())
        };
        let mut roots = HashMap::new();
        for p in procs {
            if classify(&p.path, None, "") == Tier::Normal {
                if let Some(root) = home(&p.path) {
                    roots.insert(p.id.pid, root);
                }
            }
        }
        // A portable app can spawn a private helper in a subdirectory even without registration.
        let by_pid: HashMap<_, _> = procs.iter().map(|p| (p.id.pid, p)).collect();
        for p in procs {
            let mut root = roots
                .get(&p.id.pid)
                .cloned()
                .unwrap_or_else(|| p.path.clone());
            if root == p.path
                && !result.dirs.contains_key(&root)
                && classify(&p.path, None, "") == Tier::Normal
            {
                let mut child = p;
                for _ in 0..16 {
                    let Some(parent) = by_pid.get(&child.parent) else {
                        break;
                    };
                    if parent.id.born > child.id.born
                        || parent.id == child.id
                        || classify(&parent.path, None, "") != Tier::Normal
                    {
                        break;
                    }
                    let Some((dir, _)) = parent.path.rsplit_once('\\') else {
                        break;
                    };
                    if !p.path.starts_with(&format!("{dir}\\")) || dir.len() < 5 {
                        break;
                    }
                    if let Some(registered) = roots.get(&parent.id.pid) {
                        root = registered.clone();
                        break;
                    }
                    if base_name(dir) != base_name(&parent.path).trim_end_matches(".exe")
                        && !base_name(&p.path)
                            .starts_with(base_name(&parent.path).trim_end_matches(".exe"))
                    {
                        break;
                    }
                    root = parent.path.clone();
                    child = parent;
                }
            }
            if root != p.path {
                result.aliases.insert(p.path.clone(), root.clone());
            }
            result.items.entry(root).or_default().push(p.clone());
        }
        for (path, children) in &mut result.items {
            children.sort_by_key(|p| (p.path != *path, p.id.born));
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn proc(pid: u32, parent: u32, path: &str) -> Process {
        Process {
            id: Instance {
                pid,
                born: pid as u64 * 100,
            },
            parent,
            path: norm_path(path),
            tcp: 0,
            local: 0,
        }
    }
    #[test]
    fn registered_app_includes_independent_guard_not_shared_proxy() {
        let root = r"C:\Apps\Aurora\aurora.exe";
        let app = Candidate {
            name: "Aurora".into(),
            path: root.into(),
            source: Source::Registry,
            install: Some(r"C:\Apps\Aurora\".into()),
            publisher: None,
            running: true,
        };
        let ps = [
            proc(1, 0, root),
            proc(2, 1, root),
            proc(3, 0, r"C:\Apps\Aurora\aurora_guard.exe"),
            proc(4, 1, r"C:\Apps\Aurora\8.8\tray\tray.exe"),
            proc(5, 0, r"C:\Apps\Aurora2\other.exe"),
            proc(6, 1, r"C:\Tools\SharedProxy.exe"),
            proc(7, 1, r"C:\Windows\System32\svchost.exe"),
        ];
        let g = Groups::build(&[app], &ps);
        assert_eq!(g.items[&norm_path(root)].len(), 4);
        assert_eq!(g.items.len(), 4);
    }
    #[test]
    fn generic_folder_is_not_an_application() {
        let app = Candidate {
            name: "Foo".into(),
            path: r"D:\软件\foo.exe".into(),
            source: Source::Registry,
            install: Some(r"D:\软件".into()),
            publisher: None,
            running: true,
        };
        assert_eq!(dedicated_dir(&app), None);
    }
}
