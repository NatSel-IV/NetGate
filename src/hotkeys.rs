use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    ptr::null_mut,
    sync::mpsc::{self, Receiver, Sender},
    time::Duration,
};
use windows_sys::Win32::UI::{Input::KeyboardAndMouse::*, WindowsAndMessaging::*};

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Debug)]
#[serde(default)]
pub struct Profile {
    pub path: String,
    pub name: String,
    pub rate: [u64; 2],
    pub seconds: u32,
    pub keys: [String; 2],
}
pub type Profiles = std::collections::BTreeMap<String, Profile>;
type Bindings = HashMap<(u32, u32), (String, bool)>;
fn parse(key: &str) -> Result<(u32, u32), String> {
    let mut mods = 0;
    let mut parts = key
        .split('+')
        .map(|s| s.trim().to_ascii_uppercase())
        .collect::<Vec<_>>();
    let last = parts.pop().unwrap();
    for part in parts {
        let flag = match part.as_str() {
            "CTRL" => MOD_CONTROL,
            "ALT" => MOD_ALT,
            "SHIFT" => MOD_SHIFT,
            _ => return Err(t!("修饰键支持 Ctrl、Alt、Shift", "Use Ctrl, Alt or Shift").into()),
        };
        if mods & flag != 0 {
            return Err(t!("修饰键重复", "Duplicate modifier").into());
        }
        mods |= flag;
    }
    let vk = if last.len() == 1 && last.as_bytes()[0].is_ascii_alphanumeric() && mods != 0 {
        last.as_bytes()[0] as u32
    } else if let Some(n) = last
        .strip_prefix('F')
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|n| (1..=24).contains(n) && *n != 12)
    {
        111 + n
    } else {
        return Err(t!(
            "请输入 Ctrl+Alt+字母、Ctrl+数字 或 F1–F24（不含 F12）",
            "Enter Ctrl+Alt+letter, Ctrl+digit or F1–F24 except F12"
        )
        .into());
    };
    Ok((mods, vk))
}
fn bindings(profiles: &Profiles) -> Result<Bindings, String> {
    let mut binds = Bindings::new();
    for (id, p) in profiles {
        if crate::model::stable_id(&p.path) != *id {
            return Err(t!(
                "快捷键路径与应用不一致",
                "Hotkey path does not match the app"
            )
            .into());
        }
        for (idx, s) in p.keys.iter().enumerate() {
            if s.trim().is_empty() {
                continue;
            }
            if idx == 1 && p.rate == [0, 0] {
                return Err(t!(
                    "请先填写至少一个方向的限速",
                    "Enter at least one speed limit"
                )
                .into());
            }
            if binds.insert(parse(s)?, (id.clone(), idx == 1)).is_some() {
                return Err(tf!("快捷键 {s} 重复", "Duplicate hotkey {s}"));
            }
        }
    }
    Ok(binds)
}

pub struct Keys {
    tx: Sender<(Bindings, Sender<Result<(), String>>)>,
    pub events: Receiver<(String, bool)>,
}
impl Keys {
    pub fn new(ctx: eframe::egui::Context) -> Self {
        let (tx, rx) = mpsc::channel::<(Bindings, Sender<Result<(), String>>)>();
        let (notify, events) = mpsc::channel();
        std::thread::spawn(move || unsafe {
            let mut active = HashMap::<(u32, u32), i32>::new();
            let mut targets = Bindings::new();
            let mut msg = MSG::default();
            loop {
                while PeekMessageW(&mut msg, null_mut(), WM_HOTKEY, WM_HOTKEY, PM_REMOVE) != 0 {
                    if let Some(target) = active
                        .iter()
                        .find(|(_, id)| **id == msg.wParam as i32)
                        .and_then(|(k, _)| targets.get(k))
                    {
                        let _ = notify.send(target.clone());
                        ctx.request_repaint();
                    }
                }
                match rx.recv_timeout(Duration::from_millis(20)) {
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(_) => continue,
                    Ok((desired, reply)) => {
                        let mut next = active.clone();
                        let mut failed = None;
                        for &k in desired.keys() {
                            if next.contains_key(&k) {
                                continue;
                            }
                            let Some(id) = (1..0xbfff).find(|v| !next.values().any(|x| x == v))
                            else {
                                failed = Some(t!("快捷键过多", "Too many hotkeys").to_string());
                                break;
                            };
                            if RegisterHotKey(null_mut(), id, k.0 | MOD_NOREPEAT, k.1) == 0 {
                                failed = Some(tf!(
                                    "快捷键已被占用或系统保留：{}",
                                    "Hotkey already in use or reserved ({})",
                                    std::io::Error::last_os_error()
                                ));
                                break;
                            }
                            next.insert(k, id);
                        }
                        if let Some(e) = failed {
                            for (k, id) in next {
                                if !active.contains_key(&k) {
                                    UnregisterHotKey(null_mut(), id);
                                }
                            }
                            let _ = reply.send(Err(e));
                        } else {
                            next.retain(|k, id| {
                                if desired.contains_key(k) {
                                    true
                                } else {
                                    UnregisterHotKey(null_mut(), *id);
                                    false
                                }
                            });
                            targets = desired;
                            active = next;
                            let _ = reply.send(Ok(()));
                        }
                    }
                }
            }
            for id in active.into_values() {
                UnregisterHotKey(null_mut(), id);
            }
        });
        Self { tx, events }
    }
    pub fn set(&self, profiles: &Profiles) -> Result<(), String> {
        let (tx, rx) = mpsc::channel();
        self.tx
            .send((bindings(profiles)?, tx))
            .map_err(|_| t!("快捷键服务不可用", "Hotkeys unavailable"))?;
        rx.recv()
            .map_err(|_| t!("快捷键注册失败", "Could not register hotkey"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_defaults() {
        assert!(bindings(&Profiles::new()).unwrap().is_empty());
        assert_eq!(Profile::default().keys, ["", ""]);
    }
    #[test]
    fn normalize() {
        assert_eq!(parse("ctrl + Alt + a"), parse("ALT+CTRL+A"));
        assert!(parse("F9").is_ok());
        assert!(parse("F12").is_err());
        assert!(parse("X").is_err());
    }
    #[test]
    fn reject_duplicates() {
        let path = r"C:\a.exe".to_string();
        let p = Profile {
            path: path.clone(),
            keys: ["Ctrl+G".into(), "ctrl+g".into()],
            rate: [1, 0],
            ..Default::default()
        };
        assert!(bindings(&Profiles::from([(crate::model::stable_id(&path), p)])).is_err());
    }
}

#[cfg(test)]
#[test]
fn hotkey_conflict_preserves_previous_binding() {
    let a = Keys::new(Default::default());
    let b = Keys::new(Default::default());
    let path = r"C:\example.exe".to_string();
    let profiles = Profiles::from([(
        crate::model::stable_id(&path),
        Profile {
            path,
            keys: ["Ctrl+Shift+Alt+F23".into(), "".into()],
            ..Default::default()
        },
    )]);
    a.set(&profiles).unwrap();
    assert!(b.set(&profiles).is_err());
    a.set(&Profiles::new()).unwrap();
    b.set(&profiles).unwrap();
    b.set(&Profiles::new()).unwrap();
}
