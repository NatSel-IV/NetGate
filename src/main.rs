//! NetGate 图形界面入口。
//!
//! `windows_subsystem = "windows"` 让这个 exe 成为 Windows 子系统程序：
//! 双击启动时不会先弹一个黑色控制台窗口。命令行功能在 `netgate-cli.exe` 里。

#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    if let Err(err) = netgate::app::run() {
        // GUI 程序没有控制台，错误写文件，便于排查启动失败
        netgate::app::report_startup_error(&err);
    }
}
