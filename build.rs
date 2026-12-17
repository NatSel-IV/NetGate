//! 把图标与版本信息嵌进 exe。
//!
//! Rust 本身没有资源编译能力，这里直接调用平台工具：
//! * GNU 工具链 → `windres`（MinGW-w64，w64devkit 自带）
//! * MSVC 工具链 → `rc.exe`（Windows SDK 自带）
//!
//! 找不到工具时只打 warning，不阻断构建：exe 会少一个图标资源，
//! 但运行时通过 `ViewportBuilder::with_icon` 设置的窗口图标仍然有效。

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/admin.manifest");
    println!("cargo:rerun-if-changed=assets/netgate.rc");
    println!("cargo:rerun-if-changed=assets/netgate.ico");
    println!("cargo:rerun-if-changed=assets/icon_64.rgba");

    if std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() != "windows" {
        return;
    }

    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let assets = manifest.join("assets");
    let rc = assets.join("netgate.rc");
    if !rc.exists() {
        println!("cargo:warning=缺少 {}", rc.display());
        return;
    }

    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    let release = std::env::var("PROFILE").as_deref() == Ok("release");
    if target_env == "msvc" {
        let obj = out.join("netgate.res");
        if release {
            println!("cargo:rustc-link-arg-bin=netgate=/MANIFEST:NO");
        }
        let ok = Command::new("rc")
            .current_dir(&assets)
            .arg("/nologo")
            .args(release.then_some("/dNETGATE_RELEASE"))
            .arg(format!("/fo{}", obj.display()))
            .arg(&rc)
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if ok {
            println!("cargo:rustc-link-arg-bin=netgate={}", obj.display());
        } else {
            panic!("rc.exe 无法嵌入启动清单");
        }
        return;
    }

    // GNU 工具链
    let obj = out.join("netgate_res.o");
    let ok = Command::new("windres")
        .current_dir(&assets)
        .args(release.then_some("-DNETGATE_RELEASE"))
        .arg("netgate.rc")
        .arg("-O")
        .arg("coff")
        .arg("-o")
        .arg(&obj)
        .status()
        .map(|status| status.success())
        .unwrap_or(false);

    if ok {
        println!("cargo:rustc-link-arg-bin=netgate={}", obj.display());
    } else {
        panic!("windres 无法嵌入启动清单");
    }
}
