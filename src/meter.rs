//! Passive session counters below the control handle. No packet buffers cross threads.
use super::*;
use std::sync::Mutex;
type Counts = HashMap<Instance, (String, [u64; 2])>;

pub struct Monitor {
    handle: usize,
    api: Api,
    worker: Option<thread::JoinHandle<Result<(), String>>>,
    counts: Arc<Mutex<Counts>>,
}
impl Monitor {
    pub fn start() -> Result<Self, String> {
        Self::filtered(
            c"!impostor and ((tcp and tcp.PayloadLength > 0) or (udp and udp.PayloadLength > 0))",
        )
    }
    pub fn filtered(filter: &std::ffi::CStr) -> Result<Self, String> {
        let api = load()?;
        const SNIFF: u64 = 1;
        const RECV_ONLY: u64 = 4;
        let handle = unsafe { (api.open)(filter.as_ptr(), 0, -900, SNIFF | RECV_ONLY) };
        if handle == usize::MAX || handle == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let counts = Arc::new(Mutex::new(Counts::new()));
        let copy = counts.clone();
        let worker = thread::spawn(move || {
            let mut owners: [Owners; 4] = Default::default();
            let mut buf = vec![0u8; 65600];
            loop {
                let mut addr = Address::default();
                let mut n = 0;
                if unsafe {
                    (api.recv)(
                        handle,
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut n,
                        &mut addr,
                    )
                } == 0
                {
                    return Err(std::io::Error::last_os_error().to_string());
                }
                let out = addr.flags & (1 << 17) != 0;
                let both = addr.flags & (1 << 18) != 0;
                for outbound in [out, !out].into_iter().take(if both { 2 } else { 1 }) {
                    let Some((k, len, syn)) = parse(&buf[..n as usize], outbound) else {
                        continue;
                    };
                    if len == 0 {
                        continue;
                    }
                    let owner = &mut owners[k.v6 as usize * 2 + k.tcp as usize];
                    let Some((path, id)) = owner.endpoint(k, syn)? else {
                        continue;
                    };
                    let mut counts = copy.lock().unwrap();
                    let pair = &mut counts
                        .entry(*id)
                        .or_insert_with(|| (path.clone(), [0, 0]))
                        .1;
                    pair[usize::from(!outbound)] += len as u64;
                }
            }
        });
        Ok(Self {
            api,
            handle,
            worker: Some(worker),
            counts,
        })
    }
    pub fn drain(&self) -> Counts {
        std::mem::take(&mut *self.counts.lock().unwrap())
    }
    pub fn error(&mut self) -> Option<String> {
        if self.worker.as_ref()?.is_finished() {
            return Some(
                self.worker
                    .take()?
                    .join()
                    .ok()
                    .and_then(Result::err)
                    .unwrap_or_else(|| "WinDivert".into()),
            );
        }
        None
    }
}
impl Drop for Monitor {
    fn drop(&mut self) {
        unsafe {
            (self.api.shutdown)(self.handle, 1);
        }
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
        unsafe {
            (self.api.close)(self.handle);
        }
    }
}

#[derive(Default, Clone, Copy, Debug)]
pub struct Usage {
    pub rate: [u64; 2],
    pub total: [u64; 2],
}
impl Usage {
    fn add(&mut self, n: [u64; 2]) {
        for (i, bytes) in n.into_iter().enumerate() {
            self.total[i] += bytes;
            self.rate[i] += bytes;
        }
    }
    fn normalize(&mut self, elapsed: f64) {
        for v in &mut self.rate {
            *v = (*v as f64 / elapsed).round() as u64;
        }
    }
}
#[derive(Default)]
pub struct Stats {
    pub all: Usage,
    pub apps: HashMap<String, Usage>,
    pub procs: HashMap<Instance, Usage>,
    pub history: std::collections::VecDeque<[u64; 2]>,
}
impl Stats {
    pub fn sample(&mut self, groups: &processes::Groups, counts: Counts, elapsed: Duration) {
        self.zero_rates();
        let roots: HashMap<_, _> = groups
            .items
            .iter()
            .flat_map(|(key, v)| v.iter().map(move |p| (p.id, key)))
            .collect();
        self.procs.retain(|pid, _| roots.contains_key(pid));
        for (pid, (path, bytes)) in counts {
            let key = roots
                .get(&pid)
                .copied()
                .or_else(|| groups.aliases.get(&path))
                .unwrap_or(&path);
            self.procs.entry(pid).or_default().add(bytes);
            self.apps.entry(key.clone()).or_default().add(bytes);
            self.all.add(bytes);
        }
        for u in self
            .apps
            .values_mut()
            .chain(self.procs.values_mut())
            .chain([&mut self.all])
        {
            u.normalize(elapsed.as_secs_f64().max(0.001));
        }
        if self.history.len() >= 60 {
            self.history.pop_front();
        }
        self.history.push_back(self.all.rate);
    }
    pub fn zero_rates(&mut self) {
        for u in self
            .apps
            .values_mut()
            .chain(self.procs.values_mut())
            .chain([&mut self.all])
        {
            u.rate = [0, 0];
        }
    }
}
pub fn bytes(n: u64) -> String {
    let mut v = n as f64;
    for unit in ["B", "KiB", "MiB", "GiB", "TiB"] {
        if v < 1024. || unit == "TiB" {
            return if unit == "B" || v >= 100. {
                format!("{v:.0} {unit}")
            } else {
                format!("{v:.1} {unit}")
            };
        }
        v /= 1024.;
    }
    unreachable!()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aggregate_siblings_and_keep_totals_on_idle() {
        let a = Instance { pid: 1, born: 3 };
        let b = Instance { pid: 2, born: 4 };
        let mut g = processes::Groups::default();
        g.aliases.insert("helper".into(), "app".into());
        let mut s = Stats::default();
        s.sample(
            &g,
            HashMap::from([
                (a, ("app".into(), [30, 10])),
                (b, ("helper".into(), [20, 4])),
            ]),
            Duration::from_secs(2),
        );
        assert_eq!(s.apps["app"].rate, [25, 7]);
        assert_eq!(s.procs[&b].rate, [10, 2]);
        for _ in 0..61 {
            s.sample(&g, Counts::new(), Duration::from_secs(1));
        }
        assert_eq!(s.all.rate, [0, 0]);
        assert_eq!(s.apps["app"].total, [50, 14]);
        assert_eq!(s.history.len(), 60);
        assert!(s.procs.is_empty());
        assert_eq!(bytes(1024), "1.0 KiB");
    }
}
