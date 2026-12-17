# NetGate

[Download for Windows x64](https://github.com/xiaowu520-4127/NetGate/releases/download/v1.0.0/NetGate-1.0.0-win64.zip) · [MIT](LICENSE)

**Per-app network controls for Windows 10 and 11 x64** · Rust · [简体中文](README.md)

Disconnect an app and its helpers, or expand the list to manage a single process. Set a duration to simulate a brief outage and repeat it with a hotkey.

![NetGate with sample apps and traffic](docs/english.png)

[Demo using simulated data](docs/demo.gif) · [Traffic](docs/stats.png) · [Timer, limits and hotkeys](docs/editor.png)

## Get started

1. Download `NetGate-1.0.0-win64.zip` from Releases. Exit earlier versions. Extract the entire folder, keeping the DLL and SYS beside `NetGate.exe`.
2. Launch NetGate and accept the Windows administrator prompt. To change languages, open **设置** in the top right and select **English**.
3. Press **Ctrl+F** to find an app. Toggle the group or click its name to see individual processes. PID controls expire when the process exits. Changing the group switch clears its exceptions.
4. Verify with fresh content. Cached media may keep playing, and several windows may share a network process.

## Controls

- **Configure** opens timers, upload and download limits, and two optional global hotkeys per app. Set 1–86400 seconds to resume automatically or 0 to resume manually. Use **Save and block now** for an immediate timed block. Group switches and hotkeys use the saved duration.
- Set either speed to 0 for unlimited or at least 1 B/s for a limit. Blocks take precedence. Limits resume after unblocking. Leave hotkey fields blank to unbind.
- **Traffic** shows the last 60 samples and resettable per-app totals. Monitoring starts by default and can be disabled in Settings.
- Minimize to the tray, left-click to restore or right-click to exit. Closing the window exits and releases live controls. Settings include a light palette with preset and custom accents.
- Optional update checks use a public GitHub `xiaowu520-4127/NetGate`. Checks are off by default and only notify you about stable releases. No automatic installation.

## Scope and privacy

NetGate groups apps by installation folders and process relationships. WinDivert handles identifiable IPv4 and IPv6 TCP/UDP traffic including local proxies. Group blocks can also use temporary Windows Filtering Platform rules. Shared services, short-lived sockets and protected processes can be missed. Existing firewall policies remain independent.

Rates use transport payload bytes. Extremely low limits may cause timeouts. The totals include retransmissions and local endpoints and may differ from NIC counters. Session statistics stay in memory. Packet contents are never logged. Local settings and operation logs live in `%APPDATA%\NetGate` and may include app paths. Update checks do not upload traffic, logs or app lists.

## Build

Use stable Rust on Windows x64 with a Windows SDK developer shell. Run `cargo test --locked` and `cargo build --release --locked`. GNU builds can use `build.ps1` with w64devkit. Distribute both release executables with the DLL, SYS and license from `vendor`. Rebuild after replacing the bundled components. Set `NETGATE_REPO` at compile time to prefill the public repository for new installations.

[Tests](docs/TESTING.md) · [WinDivert documentation](https://reqrypt.org/windivert-doc.html) · [WinDivert source](https://github.com/basil00/WinDivert/tree/v2.2.2) · [Third-party license](vendor/LICENSE)

The bundled WinDivert 2.2.2-A components use LGPLv3. The third-party license applies to those components only.

