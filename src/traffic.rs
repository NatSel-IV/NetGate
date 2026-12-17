//! Per-executable LAN/Internet TCP and UDP controls. No packet contents are logged.
use crate::processes::{self, Instance};
use std::collections::{BTreeMap, BTreeSet};
use std::{
    collections::{BinaryHeap, HashMap},
    ptr::null_mut,
    sync::{mpsc, Arc, RwLock},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{NetworkManagement::IpHelper::*, System::LibraryLoader::*};

#[derive(Clone, Default, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub struct Policy {
    generation: u64,
    pub blocked: bool,
    pub until: Option<Instant>,
    pub directory: Option<String>,
    pub members: BTreeSet<String>,
    pub exceptions: BTreeMap<Instance, bool>,
    pub limit: bool,
    pub rate: [u64; 2],
}
pub type Rules = HashMap<String, Policy>;
impl Policy {
    pub fn blocks(&self, id: Instance) -> bool {
        self.exceptions.get(&id).copied().unwrap_or(self.blocked)
    }
    pub fn group(&mut self, on: bool) {
        self.until = None;
        self.blocked = on;
        self.exceptions.clear();
    }
    pub fn timed_group(&mut self, on: bool, seconds: u32, now: Instant) {
        self.group(on);
        if on && seconds > 0 {
            self.until = Some(now + Duration::from_secs(seconds.min(86400) as u64));
        }
    }
    pub fn remaining(&self, now: Instant) -> Option<u64> {
        self.until
            .map(|t| t.saturating_duration_since(now).as_millis().div_ceil(1000) as u64)
    }
    pub fn toggle(&mut self, id: Instance) {
        if self.exceptions.remove(&id).is_none() {
            self.exceptions.insert(id, !self.blocked);
        }
    }
    pub fn sync(&mut self, root: &str, groups: &processes::Groups) {
        self.directory = groups.dirs.get(root).cloned();
        let list = groups
            .items
            .get(root)
            .map(Vec::as_slice)
            .unwrap_or_default();
        self.members = list
            .iter()
            .map(|p| p.path.clone())
            .filter(|p| p != root)
            .collect();
        self.exceptions
            .retain(|id, _| list.iter().any(|p| p.id == *id));
    }
}
fn filter_paths(rules: &Rules) -> BTreeSet<String> {
    // WFP app ID operates on the entire executable. With per-PID exceptions
    // use the packet engine for this group so a sibling can stay online.
    rules
        .iter()
        .filter(|(_, p)| p.blocked && p.exceptions.is_empty())
        .flat_map(|(path, p)| std::iter::once(path).chain(p.members.iter()))
        .filter(|path| std::path::Path::new(path).is_file())
        .cloned()
        .collect()
}
fn matching<'a>(rules: &'a Rules, path: &str) -> Option<(&'a String, &'a Policy)> {
    rules.get_key_value(path).or_else(|| {
        rules
            .iter()
            .filter(|(_, r)| {
                r.members.contains(path)
                    || r.directory.as_ref().is_some_and(|d| {
                        path.starts_with(d)
                            && crate::model::classify(path, None, "") == crate::model::Tier::Normal
                    })
            })
            .max_by_key(|(_, p)| p.directory.as_ref().map_or(0, String::len))
    })
}
type Shared = Arc<RwLock<Rules>>;

#[derive(Default)]
pub struct Engine {
    pub rules: Rules,
    session: Option<crate::wfp::Session>,
    pub warning: Option<String>,
    generation: u64,
    worker: Option<(
        Shared,
        thread::JoinHandle<Result<(), String>>,
        Arc<std::sync::Mutex<Option<usize>>>,
        Api,
    )>,
}
impl Engine {
    pub fn apply(&mut self, next: Rules) -> Result<(), String> {
        self.apply_filter(next, c"!impostor and (tcp or udp)")
    }
    pub(crate) fn apply_filter(
        &mut self,
        mut next: Rules,
        filter: &std::ffi::CStr,
    ) -> Result<(), String> {
        next.retain(|_, p| p.blocked || p.limit || !p.exceptions.is_empty());
        self.generation += 1;
        for (key, value) in &mut next {
            if self.rules.get(key) != Some(value) {
                value.generation = self.generation;
            }
        }
        if next.is_empty() {
            self.stop();
        } else if let Some((current, ..)) = &self.worker {
            *current.write().unwrap() = next.clone();
        } else {
            let api = load()?;
            let handle = unsafe { (api.open)(filter.as_ptr(), 0, 0, 0) };
            if handle == usize::MAX || handle == 0 {
                return Err(format!(
                    "无法启动 WinDivert：{}",
                    std::io::Error::last_os_error()
                ));
            }
            let shared = Arc::new(RwLock::new(next.clone()));
            let copy = shared.clone();
            let slot = Arc::new(std::sync::Mutex::new(Some(handle)));
            let guard = slot.clone();
            let worker = thread::spawn(move || {
                let result = run(handle, api, copy);
                if let Some(h) = guard.lock().unwrap().take() {
                    unsafe {
                        (api.close)(h);
                    }
                }
                result
            });
            self.worker = Some((shared, worker, slot, api));
        }
        let paths = filter_paths(&next);
        if paths.is_empty() {
            self.session = None;
        } else if !self.session.as_ref().is_some_and(|s| s.paths == paths) {
            self.session = match crate::wfp::Session::open(paths) {
                Ok(s) => Some(s),
                Err(e) => {
                    self.warning = Some(format!("{e}，当前仅使用实时数据包控制"));
                    None
                }
            };
        }
        self.rules = next;
        Ok(())
    }
    pub fn expire(&mut self, now: Instant) -> Result<Vec<String>, String> {
        let due: Vec<_> = self
            .rules
            .iter()
            .filter(|(_, p)| p.until.is_some_and(|t| t <= now))
            .map(|(k, _)| k.clone())
            .collect();
        if !due.is_empty() {
            let mut next = self.rules.clone();
            for key in &due {
                next.get_mut(key).unwrap().group(false);
            }
            self.apply(next)?;
        }
        Ok(due)
    }
    pub fn error(&mut self) -> Option<String> {
        if self.worker.as_ref().is_some_and(|w| w.1.is_finished()) {
            self.rules.clear();
            self.session = None;
            return self.stop().or(Some("网络控制线程已停止".into()));
        }
        None
    }
    fn stop(&mut self) -> Option<String> {
        let (current, worker, h, api) = self.worker.take()?;
        current.write().unwrap().clear();
        if let Some(h) = *h.lock().unwrap() {
            unsafe {
                (api.shutdown)(h, 1);
            }
        }
        let result = worker.join();
        result.ok().and_then(Result::err)
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
struct Address {
    timestamp: i64,
    flags: u32,
    reserved: u32,
    extra: [u64; 8],
}
#[derive(Clone, Copy)]
struct Api {
    open: unsafe extern "C" fn(*const i8, i32, i16, u64) -> usize,
    recv: unsafe extern "C" fn(usize, *mut u8, u32, *mut u32, *mut Address) -> i32,
    send: unsafe extern "C" fn(usize, *const u8, u32, *mut u32, *const Address) -> i32,
    shutdown: unsafe extern "C" fn(usize, i32) -> i32,
    close: unsafe extern "C" fn(usize) -> i32,
}
fn load() -> Result<Api, String> {
    use std::os::windows::ffi::OsStrExt;
    static API: std::sync::OnceLock<Api> = std::sync::OnceLock::new();
    if let Some(a) = API.get() {
        return Ok(*a);
    }
    let dir = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .parent()
        .unwrap()
        .to_owned();
    for (file, bytes) in [
        (
            "WinDivert.dll",
            include_bytes!("../vendor/WinDivert.dll").as_slice(),
        ),
        (
            "WinDivert64.sys",
            include_bytes!("../vendor/WinDivert64.sys").as_slice(),
        ),
    ] {
        if std::fs::read(dir.join(file)).ok().as_deref() != Some(bytes) {
            return Err(format!("{file} 缺失或版本不匹配，请完整解压发布包"));
        }
    }
    let name: Vec<_> = dir
        .join("WinDivert.dll")
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    unsafe {
        let lib = LoadLibraryExW(
            name.as_ptr(),
            null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
        );
        if lib.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        macro_rules! func {
            ($n:literal) => {
                std::mem::transmute(
                    GetProcAddress(lib, concat!("WinDivert", $n, "\0").as_ptr())
                        .ok_or("WinDivert 接口不可用")?,
                )
            };
        }
        let api = Api {
            open: func!("Open"),
            recv: func!("Recv"),
            send: func!("Send"),
            shutdown: func!("Shutdown"),
            close: func!("Close"),
        };
        let _ = API.set(api);
        Ok(api)
    }
}

#[derive(Clone, Copy, Hash, PartialEq, Eq, Debug)]
struct Key {
    v6: bool,
    tcp: bool,
    local: [u8; 16],
    remote: [u8; 16],
    port: u16,
    peer: u16,
}
fn v4(a: [u8; 4]) -> [u8; 16] {
    let mut x = [0; 16];
    x[..4].copy_from_slice(&a);
    x
}
fn parse(data: &[u8], out: bool) -> Option<(Key, usize, bool)> {
    let v6 = data.first()? >> 4 == 6;
    let (mut pos, mut proto, src, dst) = if v6 {
        (
            40usize,
            *data.get(6)?,
            data.get(8..24)?.try_into().ok()?,
            data.get(24..40)?.try_into().ok()?,
        )
    } else {
        (
            usize::from(data[0] & 15) * 4,
            *data.get(9)?,
            v4(data.get(12..16)?.try_into().ok()?),
            v4(data.get(16..20)?.try_into().ok()?),
        )
    };
    while v6 && matches!(proto, 0 | 43 | 44 | 60 | 51) {
        let h = data.get(pos..pos + 2)?;
        pos += match proto {
            44 => 8,
            51 => (h[1] as usize + 2) * 4,
            _ => (h[1] as usize + 1) * 8,
        };
        proto = h[0];
    }
    let tcp = proto == 6;
    if !tcp && proto != 17 {
        return None;
    }
    let t = data.get(pos..)?;
    let len = if tcp {
        (*t.get(12)? >> 4) as usize * 4
    } else {
        8
    };
    let payload = t.len().checked_sub(len)?;
    let a = u16::from_ne_bytes(t.get(..2)?.try_into().ok()?);
    let b = u16::from_ne_bytes(t.get(2..4)?.try_into().ok()?);
    let (local, remote, port, peer) = if out {
        (src, dst, a, b)
    } else {
        (dst, src, b, a)
    };
    Some((
        Key {
            v6,
            tcp,
            local,
            remote: if tcp { remote } else { [0; 16] },
            port,
            peer: if tcp { peer } else { 0 },
        },
        payload,
        tcp && out && t.get(13)? & 2 != 0,
    ))
}

#[cfg(test)]
fn image(pid: u32) -> Option<String> {
    processes::identify(pid).map(|v| v.0)
}
#[derive(Default)]
struct Owners {
    entries: HashMap<Key, u32>,
    paths: HashMap<u32, Option<(String, Instance)>>,
    last: Option<Instant>,
}
impl Owners {
    fn refresh(&mut self, v6: bool, tcp: bool) -> Result<(), String> {
        let af = if v6 { 23 } else { 2 };
        let mut buf = vec![0u32; 8192];
        loop {
            let mut size = (buf.len() * 4) as u32;
            let code = unsafe {
                if tcp {
                    GetExtendedTcpTable(
                        buf.as_mut_ptr().cast(),
                        &mut size,
                        0,
                        af,
                        TCP_TABLE_OWNER_PID_ALL,
                        0,
                    )
                } else {
                    GetExtendedUdpTable(
                        buf.as_mut_ptr().cast(),
                        &mut size,
                        0,
                        af,
                        UDP_TABLE_OWNER_PID,
                        0,
                    )
                }
            };
            if code == 122 && size < 64 * 1024 * 1024 {
                buf.resize(size as usize / 4 + 1024, 0);
                continue;
            }
            if code != 0 {
                return Err(format!("读取网络进程表失败 ({code})"));
            }
            break;
        }
        self.entries.clear();
        self.paths.clear();
        let mut put = |local, remote, port: u32, peer: u32, pid| {
            if pid == 0 {
                return;
            }
            let key = Key {
                v6,
                tcp,
                local,
                remote,
                port: port as u16,
                peer: peer as u16,
            };
            self.entries
                .entry(key)
                .and_modify(|v| {
                    if *v != pid {
                        *v = 0
                    }
                })
                .or_insert(pid);
        };
        macro_rules! rows {
            ($ty:ty,$r:ident,$expr:expr) => {{
                let count = buf[0] as usize;
                if count > (buf.len() - 1) * 4 / std::mem::size_of::<$ty>() {
                    return Err("无效网络进程表".into());
                }
                // All four Windows OWNER_PID rows are DWORD aligned, after the count.
                for $r in
                    unsafe { std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<$ty>(), count) }
                {
                    $expr
                }
            }};
        }
        match (v6, tcp) {
            (true, true) => rows!(
                MIB_TCP6ROW_OWNER_PID,
                r,
                put(
                    r.ucLocalAddr,
                    r.ucRemoteAddr,
                    r.dwLocalPort,
                    r.dwRemotePort,
                    r.dwOwningPid
                )
            ),
            (true, false) => rows!(
                MIB_UDP6ROW_OWNER_PID,
                r,
                put(r.ucLocalAddr, [0; 16], r.dwLocalPort, 0, r.dwOwningPid)
            ),
            (false, true) => rows!(
                MIB_TCPROW_OWNER_PID,
                r,
                put(
                    v4(r.dwLocalAddr.to_ne_bytes()),
                    v4(r.dwRemoteAddr.to_ne_bytes()),
                    r.dwLocalPort,
                    r.dwRemotePort,
                    r.dwOwningPid
                )
            ),
            (false, false) => rows!(
                MIB_UDPROW_OWNER_PID,
                r,
                put(
                    v4(r.dwLocalAddr.to_ne_bytes()),
                    [0; 16],
                    r.dwLocalPort,
                    0,
                    r.dwOwningPid
                )
            ),
        }
        self.last = Some(Instant::now());
        Ok(())
    }
    fn pid(&self, k: Key) -> Option<u32> {
        self.entries
            .get(&k)
            .or_else(|| {
                if !k.tcp {
                    self.entries.get(&Key {
                        local: [0; 16],
                        ..k
                    })
                } else {
                    None
                }
            })
            .copied()
    }
    fn endpoint(&mut self, k: Key, syn: bool) -> Result<Option<&(String, Instance)>, String> {
        let age = self.last.map(|t| t.elapsed()).unwrap_or(Duration::MAX);
        if syn || age >= Duration::from_millis(250) || self.pid(k).is_none() {
            self.refresh(k.v6, k.tcp)?;
        }
        let Some(pid) = self.pid(k) else {
            return Ok(None);
        };
        if pid == 0 {
            return Ok(None);
        }
        Ok(self
            .paths
            .entry(pid)
            .or_insert_with(|| processes::identify(pid))
            .as_ref())
    }
}

pub fn connection_counts() -> HashMap<u32, (u32, u32)> {
    let mut counts = HashMap::new();
    for v6 in [false, true] {
        let mut table = Owners::default();
        if table.refresh(v6, true).is_err() {
            continue;
        }
        for (k, pid) in table.entries {
            if k.peer == 0 || pid == 0 {
                continue;
            }
            let count = counts.entry(pid).or_insert((0, 0));
            count.0 += 1;
            if k.remote == std::net::Ipv6Addr::LOCALHOST.octets() || (!k.v6 && k.remote[0] == 127) {
                count.1 += 1;
            }
        }
    }
    counts
}
fn schedule(last: Instant, now: Instant, size: usize, bps: u64) -> Instant {
    last.max(now) + Duration::from_nanos((size as u64 * 1_000_000_000).div_ceil(bps))
}
type Packet = std::cmp::Reverse<(Instant, u64, String, u64, Address, Vec<u8>)>;
fn send(api: Api, h: usize, addr: &Address, data: &[u8]) -> Result<(), String> {
    if unsafe { (api.send)(h, data.as_ptr(), data.len() as u32, null_mut(), addr) } == 0 {
        let e = std::io::Error::last_os_error();
        if !matches!(e.raw_os_error(), Some(1232 | 1231 | 592)) {
            return Err(format!("转发失败：{e}"));
        }
    }
    Ok(())
}
fn delayed(rx: mpsc::Receiver<Packet>, rules: Shared, api: Api, h: usize) -> Result<(), String> {
    let mut pending = BinaryHeap::<Packet>::new();
    let mut last_clean = Instant::now();
    loop {
        let wait = pending
            .peek()
            .map(|p| p.0 .0.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_millis(100))
            .min(Duration::from_millis(100));
        match rx.recv_timeout(wait) {
            Ok(p) => {
                if pending.len() < 2048 {
                    pending.push(p)
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            Err(_) => {}
        }
        if last_clean.elapsed() > Duration::from_millis(250) {
            let current = rules.read().unwrap();
            pending.retain(|p| current.get(&p.0 .2).map(|r| r.generation) == Some(p.0 .3));
            last_clean = Instant::now();
        }
        while pending.peek().is_some_and(|p| p.0 .0 <= Instant::now()) {
            let std::cmp::Reverse((_, _, key, policy, addr, data)) = pending.pop().unwrap();
            if rules.read().unwrap().get(&key).map(|p| p.generation) == Some(policy) {
                send(api, h, &addr, &data)?
            }
        }
    }
}
fn run(h: usize, api: Api, rules: Shared) -> Result<(), String> {
    let (tx, rx) = mpsc::sync_channel(512);
    let copy = rules.clone();
    let thread = thread::spawn(move || {
        let result = delayed(rx, copy, api, h);
        if result.is_err() {
            unsafe {
                (api.shutdown)(h, 1);
            }
        }
        result
    });
    let mut owners: [Owners; 4] = Default::default();
    let mut data = vec![0u8; 65600];
    let mut serial = 0;
    let mut clocks = HashMap::new();
    let result = (|| loop {
        let mut addr = Address::default();
        let mut n = 0;
        if unsafe { (api.recv)(h, data.as_mut_ptr(), data.len() as u32, &mut n, &mut addr) } == 0 {
            return Err(format!(
                "实时控制已停止：{}",
                std::io::Error::last_os_error()
            ));
        }
        let bytes = &data[..n as usize];
        let out = addr.flags & (1 << 17) != 0;
        // WinDivert reports both directions of a loopback exchange as outbound.
        // Resolve both endpoints, including the application's receiving socket.
        let local = addr.flags & (1 << 18) != 0;
        let mut blocked = false;
        let mut pacing = None;
        for outbound in [out, !out].into_iter().take(if local { 2 } else { 1 }) {
            let Some((k, size, syn)) = parse(bytes, outbound) else {
                continue;
            };
            let owner = &mut owners[k.v6 as usize * 2 + k.tcp as usize];
            let Some((path, id)) = owner.endpoint(k, syn)? else {
                continue;
            };
            let policies = rules.read().unwrap();
            if let Some((root, p)) = matching(&policies, path) {
                if p.blocks(*id) {
                    blocked = true;
                    break;
                }
                let dir = usize::from(!outbound);
                let rate = p.rate[dir];
                if p.limit
                    && rate > 0
                    && size > 0
                    && pacing.as_ref().map_or(true, |&(_, _, _, _, r)| rate < r)
                {
                    pacing = Some((root.clone(), p.generation, dir, size, rate));
                }
            }
        }
        if blocked {
            continue;
        }
        if let Some((path, version, dir, size, rate)) = pacing {
            let now = Instant::now();
            let (generation, last) = clocks.entry((path.clone(), dir)).or_insert((version, now));
            if *generation != version {
                *generation = version;
                *last = now;
            }
            if last.saturating_duration_since(now) > Duration::from_millis(450) {
                continue;
            }
            *last = schedule(*last, now, size, rate);
            serial += 1;
            let _ = tx.try_send(std::cmp::Reverse((
                *last,
                serial,
                path,
                version,
                addr,
                bytes.to_vec(),
            )));
            continue;
        }
        send(api, h, &addr, bytes)?;
    })();
    drop(tx);
    thread.join().map_err(|_| "限速队列中断")??;
    result
}

#[path = "meter.rs"]
pub mod meter;

#[cfg(test)]
mod tests {
    #[test]
    fn countdown_cancellation_and_expiry() {
        let mut p = Policy::default();
        let now = Instant::now();
        p.timed_group(true, 2, now);
        assert_eq!(p.remaining(now + Duration::from_millis(1500)), Some(1));
        p.group(false);
        assert_eq!(p.until, None);
        p.timed_group(true, 0, now);
        assert_eq!(p.until, None);
        p.timed_group(true, 3, now);
        let mut e = Engine::default();
        e.rules.insert("app".into(), p);
        assert!(e.expire(now).unwrap().is_empty());
        assert_eq!(e.expire(now + Duration::from_secs(3)).unwrap(), vec!["app"]);
        assert!(e.rules.is_empty());
    }
    use super::*;
    #[test]
    fn byte_budget_and_independent_directions() {
        let t = Instant::now();
        assert_eq!(schedule(t, t, 1, 1) - t, Duration::from_secs(1));
        assert_eq!(schedule(t, t, 1500, 1) - t, Duration::from_secs(1500));
        let a = schedule(t, t, 100, 1000);
        let b = schedule(t, t, 100, 100);
        assert_eq!(schedule(a, t, 100, 1000) - t, Duration::from_millis(200));
        assert_eq!(b - t, Duration::from_secs(1));
    }
    #[test]
    fn ipv6_reverse() {
        let mut bytes = [0u8; 65];
        bytes[0] = 96;
        bytes[6] = 6;
        bytes[23] = 1;
        bytes[39] = 2;
        bytes[41] = 42;
        bytes[43] = 43;
        bytes[52] = 80;
        let (out, size, _) = parse(&bytes, true).unwrap();
        assert_eq!(size, 5);
        bytes.swap(23, 39);
        bytes.swap(41, 43);
        assert_eq!(out, parse(&bytes, false).unwrap().0);
    }
    #[test]
    fn tcp_real_owner() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
        let mut bytes = [0u8; 40];
        bytes[0] = 69;
        bytes[9] = 6;
        bytes[32] = 80;
        bytes[12..20].copy_from_slice(&[127, 0, 0, 1, 127, 0, 0, 1]);
        bytes[20..22].copy_from_slice(&client.local_addr().unwrap().port().to_be_bytes());
        bytes[22..24].copy_from_slice(&port.to_be_bytes());
        let mut table = Owners::default();
        let key = parse(&bytes, true).unwrap().0;
        assert_eq!(
            table.endpoint(key, true).unwrap().map(|v| &v.0),
            image(std::process::id()).as_ref()
        );
        assert_eq!(table.pid(key), Some(std::process::id()));
    }
    #[test]
    fn udp_real_owner_bidirectional() {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let mut data = [0u8; 32];
        data[0] = 69;
        data[9] = 17;
        data[12] = 10;
        data[16] = 20;
        data[20..22].copy_from_slice(&port.to_be_bytes());
        data[23] = 9;
        let (key, size, _) = parse(&data, true).unwrap();
        assert_eq!(size, 4);
        let mut table = Owners::default();
        table.refresh(false, false).unwrap();
        assert_eq!(table.pid(key), Some(std::process::id()));
        data.swap(12, 16);
        data.swap(20, 22);
        data.swap(21, 23);
        assert_eq!(parse(&data, false).unwrap().0, key);
    }
    #[test]
    fn driver_layout() {
        assert_eq!(std::mem::size_of::<Address>(), 80);
    }
}

#[cfg(test)]
mod simulated {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    };
    struct Harness {
        packets: Mutex<std::collections::VecDeque<(Address, Vec<u8>)>>,
        sent: AtomicUsize,
        first: Mutex<Option<Instant>>,
    }
    unsafe extern "C" fn recv(
        h: usize,
        buf: *mut u8,
        _: u32,
        len: *mut u32,
        a: *mut Address,
    ) -> i32 {
        let sim = &*(h as *const Harness);
        let item = sim.packets.lock().unwrap().pop_front();
        let Some((addr, bytes)) = item else {
            thread::sleep(Duration::from_millis(175));
            return 0;
        };
        *len = bytes.len() as u32;
        *a = addr;
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
        1
    }
    unsafe extern "C" fn send(
        h: usize,
        _: *const u8,
        _: u32,
        _: *mut u32,
        _: *const Address,
    ) -> i32 {
        let sim = &*(h as *const Harness);
        sim.first.lock().unwrap().get_or_insert_with(Instant::now);
        sim.sent.fetch_add(1, Ordering::SeqCst);
        1
    }
    unsafe extern "C" fn open(_: *const i8, _: i32, _: i16, _: u64) -> usize {
        0
    }
    unsafe extern "C" fn shutdown(_: usize, _: i32) -> i32 {
        1
    }
    unsafe extern "C" fn close(_: usize) -> i32 {
        1
    }

    // Only the routing decision sees these synthetic headers. Neither function
    // points at a real driver and the mock sender just counts forwarded packets.
    fn forwarded(items: Vec<(Address, Vec<u8>)>, rules: Rules) -> usize {
        let sim = Harness {
            packets: Mutex::new(items.into()),
            sent: AtomicUsize::new(0),
            first: Mutex::new(None),
        };
        let api = Api {
            open,
            send,
            recv,
            shutdown,
            close,
        };
        let _ = run(
            &sim as *const Harness as usize,
            api,
            Arc::new(RwLock::new(rules)),
        );
        sim.sent.load(Ordering::SeqCst)
    }
    fn loop_packet(k: Key, reverse: bool) -> (Address, Vec<u8>) {
        let mut b = vec![0u8; if k.v6 { 60 } else { 40 }];
        let (src, dst, sport, dport) = if reverse {
            (k.remote, k.local, k.peer, k.port)
        } else {
            (k.local, k.remote, k.port, k.peer)
        };
        let offset = if k.v6 {
            b[0] = 96;
            b[6] = 6;
            b[8..24].copy_from_slice(&src);
            b[24..40].copy_from_slice(&dst);
            40
        } else {
            b[0] = 69;
            b[9] = 6;
            b[12..16].copy_from_slice(&src[..4]);
            b[16..20].copy_from_slice(&dst[..4]);
            20
        };
        b[offset..offset + 2].copy_from_slice(&sport.to_ne_bytes());
        b[offset + 2..offset + 4].copy_from_slice(&dport.to_ne_bytes());
        b[offset + 12] = 80;
        (
            Address {
                flags: (1 << 17) | (1 << 18),
                ..Default::default()
            },
            b,
        )
    }
    #[test]
    fn loopback_tls_client_and_reply() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let k = Key {
            v6: false,
            tcp: true,
            local: v4([127, 0, 0, 1]),
            remote: v4([127, 0, 0, 1]),
            port: client.local_addr().unwrap().port().to_be(),
            peer: listener.local_addr().unwrap().port().to_be(),
        };
        let frames = vec![loop_packet(k, false), loop_packet(k, true)];
        assert_eq!(forwarded(frames.clone(), Rules::new()), 2);
        let path = image(std::process::id()).unwrap();
        let rules = Rules::from([(
            path,
            Policy {
                blocked: true,
                ..Default::default()
            },
        )]);
        assert_eq!(forwarded(frames, rules), 0);
    }
    #[test]
    #[ignore = "read-only validation for a locally running app (NETGATE_TEST_APP), no traffic interception"]
    fn local_app_snapshot_simulation() {
        let exe = std::env::var("NETGATE_TEST_APP")
            .expect("Set NETGATE_TEST_APP to the executable file name")
            .to_lowercase();
        let apps = crate::discovery::scan_apps().unwrap();
        let ps = processes::snapshot().unwrap();
        let groups = processes::Groups::build(&apps, &ps);
        let (path, members) = groups
            .items
            .iter()
            .find(|(k, _)| crate::model::base_name(k) == exe)
            .expect("App not running");
        let mut policy = Policy::default();
        policy.sync(path, &groups);
        policy.group(true);
        let mut packets = Vec::new();
        let mut hits = HashMap::new();
        for v6 in [true, false] {
            let mut table = Owners::default();
            table.refresh(v6, true).unwrap();
            for (&k, &pid) in &table.entries {
                if k.peer == 0
                    || (!k.v6 && k.remote[0] != 127)
                    || (k.v6 && k.remote != std::net::Ipv6Addr::LOCALHOST.octets())
                {
                    continue;
                }
                if let Some(member) = members.iter().find(|m| m.id.pid == pid) {
                    *hits.entry(member.id).or_insert(0) += 2;
                    packets.extend([loop_packet(k, false), loop_packet(k, true)]);
                }
            }
        }
        println!(
            "group={} helper_paths={} proxy_connections={}",
            members.len(),
            policy.members.len(),
            packets.len() / 2
        );
        assert!(!packets.is_empty());
        let rules = Rules::from([(path.clone(), policy.clone())]);
        assert_eq!(forwarded(packets.clone(), rules), 0);
        let (&target, &num) = hits.iter().max_by_key(|(_, n)| **n).unwrap();
        policy.group(false);
        policy.toggle(target);
        assert_eq!(
            forwarded(packets.clone(), Rules::from([(path.clone(), policy)])),
            packets.len() - num
        );
        assert_eq!(forwarded(packets.clone(), Rules::new()), packets.len());
        println!(
            "test headers={} PID-only drops={} restored={}",
            packets.len(),
            num,
            packets.len()
        );
    }
    #[test]
    fn session_blocks_restores_and_limits_by_direction() {
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        let api = Api {
            open,
            send,
            recv,
            shutdown,
            close,
        };
        for (block, rate, out, pass, wait) in [
            (true, [0, 0], true, 0, 0),
            (true, [0, 0], false, 0, 0),
            (false, [0, 0], true, 1, 0),
            (false, [1000, 1], true, 1, 100),
            (false, [1, 1000], false, 1, 100),
            (false, [1, 0], true, 0, 0),
        ] {
            let mut buf = vec![0; 128];
            buf[0] = 69;
            buf[9] = 17;
            buf[12] = 10;
            buf[16] = 20;
            let off = if out { 20 } else { 22 };
            buf[off..off + 2].copy_from_slice(&port.to_be_bytes());
            let addr = Address {
                flags: if out { 1 << 17 } else { 0 },
                ..Default::default()
            };
            let sim = Harness {
                packets: Mutex::new([(addr, buf)].into()),
                sent: AtomicUsize::new(0),
                first: Mutex::new(None),
            };
            let path = image(std::process::id()).unwrap();
            let rules = Rules::from([(
                path,
                Policy {
                    blocked: block,
                    limit: rate != [0, 0],
                    rate,
                    ..Default::default()
                },
            )]);
            let start = Instant::now();
            let _ = run(
                &sim as *const Harness as usize,
                api,
                Arc::new(RwLock::new(rules)),
            );
            assert_eq!(sim.sent.load(Ordering::SeqCst), pass);
            if pass == 1 {
                assert!(sim.first.lock().unwrap().unwrap() - start >= Duration::from_millis(wait));
            }
        }
    }
}

#[cfg(test)]
mod group_tests {
    use super::*;
    #[test]
    fn process_instance_and_reset() {
        let mut p = Policy::default();
        let x = Instance { pid: 22, born: 3 };
        let other = Instance { pid: 23, born: 3 };
        let reuse = Instance { pid: 22, born: 4 };
        p.toggle(x);
        assert!(p.blocks(x) && !p.blocks(other) && !p.blocks(reuse));
        p.group(true);
        p.toggle(x);
        assert!(!p.blocks(x) && p.blocks(other) && p.blocks(reuse));
        p.group(false);
        assert!(!p.blocks(other) && p.exceptions.is_empty());
    }
    #[test]
    fn new_helper_uses_directory_boundary() {
        let root = r"d:\app\app.exe";
        let rules = Rules::from([(
            root.into(),
            Policy {
                blocked: true,
                directory: Some(r"d:\app\".into()),
                ..Default::default()
            },
        )]);
        assert!(matching(&rules, r"d:\app\v3\helper.exe").is_some());
        assert!(matching(&rules, r"d:\app2\proxy.exe").is_none());
    }
}
