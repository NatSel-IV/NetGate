//! NetGate 库入口。
//!
//! GUI 与 CLI 两个可执行文件共用这一套实现：
//! * `netgate.exe`      —— Windows 子系统程序，双击不弹控制台
//! * `netgate-cli.exe`  —— 控制台程序，保留 `--status` / `--block` 等输出

thread_local! {static ENGLISH:std::cell::Cell<bool> = const { std::cell::Cell::new(false) };}
pub(crate) fn english() -> bool {
    ENGLISH.with(|v| v.get())
}
macro_rules! t {
    ($zh:literal, $en:literal) => {
        if crate::english() {
            $en
        } else {
            $zh
        }
    };
}
macro_rules! tf {
    ($zh:literal, $en:literal $(,$arg:expr)* $(,)?) => {
        if crate::english(){format!($en $(,$arg)*)}else{format!($zh $(,$arg)*)}
    };
}
pub mod app;
pub mod cli;
pub mod discovery;
pub mod firewall;
mod hotkeys;
pub mod log;
pub mod model;
pub mod ps;
pub mod store;
pub mod theme;
pub mod timeutil;
mod traffic;
mod tray;
mod updates;
pub mod widgets;
pub mod worker;

mod processes;
mod wfp;

#[test]
fn switch_interface_language() {
    ENGLISH.with(|v| v.set(true));
    assert_eq!(model::NetState::Blocked.label(), "Blocked");
    assert_eq!(firewall::profile_display("Public"), "Public");
    ENGLISH.with(|v| v.set(false));
    assert_eq!(model::NetState::Blocked.label(), "阻断规则");
}
