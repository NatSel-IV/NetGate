//! Isolated integration check. Only intercept traffic to the loopback test ports.
//! Prepare copies netgate-probe.exe and netgate-helper.exe in a dedicated test folder.
#![allow(dead_code)]
use netgate::{discovery, model};
#[path = "../src/processes.rs"]
mod processes;
#[path = "../src/traffic.rs"]
mod traffic;
#[path = "../src/wfp.rs"]
mod wfp;
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    net::*,
    os::windows::process::CommandExt,
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};
use traffic::{Engine, Policy, Rules};
const WAIT: Duration = Duration::from_millis(750);
fn client(t: u16, u: u16) {
    let addr = SocketAddr::from(([127, 0, 0, 1], t));
    let mut held = None;
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        let passed = (|| -> std::io::Result<bool> {
            let mut b = [0; 1];
            if line == "udp" {
                let sock = UdpSocket::bind("127.0.0.1:0")?;
                sock.set_read_timeout(Some(WAIT))?;
                sock.send_to(&[42], ("127.0.0.1", u))?;
                sock.recv_from(&mut b)?;
            } else {
                let mut stream = if line == "held" {
                    held.take().unwrap()
                } else {
                    TcpStream::connect_timeout(&addr, WAIT)?
                };
                stream.set_read_timeout(Some(WAIT))?;
                stream.set_write_timeout(Some(WAIT))?;
                stream.write_all(&[42])?;
                stream.read_exact(&mut b)?;
                if line == "open" {
                    held = Some(stream);
                }
            }
            Ok(b[0] == 42)
        })()
        .unwrap_or(false);
        println!("{}", if passed { "online" } else { "offline" });
    }
}
struct Probe {
    child: Child,
    id: processes::Instance,
    path: String,
}
impl Probe {
    fn new(name: &str, t: u16, u: u16) -> Self {
        let exe = std::env::current_exe().unwrap().with_file_name(name);
        assert_eq!(
            std::fs::read(&exe).unwrap(),
            std::fs::read(std::env::current_exe().unwrap()).unwrap()
        );
        let child = Command::new(exe)
            .args([t.to_string(), u.to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .creation_flags(0x08000000)
            .spawn()
            .unwrap();
        let (path, id) = processes::identify(child.id()).unwrap();
        Self { child, path, id }
    }
    fn check(&mut self, mode: &str, online: bool, log: &mut File) -> bool {
        writeln!(self.child.stdin.as_mut().unwrap(), "{mode}").unwrap();
        let mut reply = String::new();
        BufReader::new(self.child.stdout.as_mut().unwrap())
            .read_line(&mut reply)
            .unwrap();
        let pass = reply.trim() == if online { "online" } else { "offline" };
        writeln!(
            log,
            "{} pid={} {mode} {}",
            if pass { "PASS" } else { "FAIL" },
            self.id.pid,
            reply.trim()
        )
        .unwrap();
        pass
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        self.child.stdin.take();
        let _ = self.child.wait();
    }
}
fn verify(log: &mut File) -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let t = listener.local_addr().unwrap().port();
    let u = socket.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut b = [0; 1];
                while conn.read_exact(&mut b).is_ok() {
                    if conn.write_all(&b).is_err() {
                        break;
                    }
                }
            });
        }
    });
    thread::spawn(move || {
        let mut b = [0];
        while let Ok((_, src)) = socket.recv_from(&mut b) {
            let _ = socket.send_to(&b, src);
        }
    });
    let filter=std::ffi::CString::new(format!("loopback and !impostor and ((tcp and (tcp.SrcPort == {t} or tcp.DstPort == {t})) or (udp and (udp.SrcPort == {u} or udp.DstPort == {u})))")).unwrap();
    let monitor = traffic::meter::Monitor::filtered(&filter)?;
    let mut a = Probe::new("netgate-probe.exe", t, u);
    let mut b = Probe::new("netgate-probe.exe", t, u);
    let mut c = Probe::new("netgate-helper.exe", t, u);
    writeln!(log, "baseline: two instances + helper").unwrap();
    let mut good = a.check("open", true, log)
        & a.check("udp", true, log)
        & b.check("tcp", true, log)
        & c.check("tcp", true, log);
    if !good {
        return Err("baseline failed".into());
    }
    thread::sleep(Duration::from_millis(250));
    let totals = monitor.drain();
    let pair = totals.get(&a.id).map(|e| e.1).unwrap_or_default();
    let counted = pair[0] > 0 && pair[1] > 0;
    good &= counted;
    writeln!(
        log,
        "{} passive up/down {:?}",
        if counted { "PASS" } else { "FAIL" },
        pair
    )
    .unwrap();
    let mut engine = Engine::default();
    let mut p = Policy::default();
    p.members.insert(c.path.clone());

    let root = a.path.clone();

    let rules = |p: &Policy| Rules::from([(root.clone(), p.clone())]);
    p.toggle(a.id);
    writeln!(log, "only first PID blocked, including existing connection").unwrap();
    engine.apply_filter(rules(&p), &filter)?;
    good &= a.check("held", false, log)
        & a.check("tcp", false, log)
        & a.check("udp", false, log)
        & b.check("tcp", true, log)
        & b.check("udp", true, log)
        & c.check("tcp", true, log);
    if let Some(err) = engine.error() {
        return Err(err);
    }
    writeln!(log, "whole group").unwrap();
    p.group(true);
    engine.apply_filter(rules(&p), &filter)?;
    if let Some(err) = engine.warning.take() {
        writeln!(log, "WFP error {err}").unwrap();
        good = false;
    }
    good &= a.check("tcp", false, log)
        & b.check("tcp", false, log)
        & c.check("tcp", false, log)
        & c.check("udp", false, log);
    writeln!(log, "allow second PID only").unwrap();
    p.toggle(b.id);
    engine.apply_filter(rules(&p), &filter)?;
    good &= a.check("tcp", false, log) & b.check("tcp", true, log) & c.check("udp", false, log);
    engine.apply_filter(Default::default(), &filter)?;
    writeln!(log, "restored").unwrap();
    good &= a.check("tcp", true, log)
        & b.check("tcp", true, log)
        & c.check("tcp", true, log)
        & c.check("udp", true, log);
    let _ = monitor.drain();
    p.timed_group(true, 2, std::time::Instant::now());
    engine.apply_filter(rules(&p), &filter)?;
    good &= a.check("udp", false, log);
    thread::sleep(Duration::from_millis(100));
    let offline = monitor.drain().get(&a.id).is_none();
    writeln!(
        log,
        "{} dropped traffic excluded",
        if offline { "PASS" } else { "FAIL" }
    )
    .unwrap();
    good &= offline;
    thread::sleep(
        p.until
            .unwrap()
            .saturating_duration_since(std::time::Instant::now()),
    );
    let done = engine.expire(std::time::Instant::now())? == [root.clone()];
    writeln!(log, "{} expiry", if done { "PASS" } else { "FAIL" }).unwrap();
    good &= done & a.check("tcp", true, log) & c.check("udp", true, log);
    if good {
        Ok(())
    } else {
        Err("one or more checks failed".into())
    }
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 3 {
        return client(args[1].parse().unwrap(), args[2].parse().unwrap());
    }
    let mut log = File::create(
        std::env::current_exe()
            .unwrap()
            .with_file_name("result.txt"),
    )
    .unwrap();
    let result = verify(&mut log);
    writeln!(log, "{result:?}").unwrap();
    if result.is_err() {
        std::process::exit(1)
    }
}
