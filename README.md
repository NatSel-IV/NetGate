# NetGate

[下载 Windows x64 版](https://github.com/xiaowu520-4127/NetGate/releases/download/v1.0.0/NetGate-1.0.0-win64.zip) · [MIT](LICENSE)

**Windows 应用网络控制工具**　·　Windows 10 / 11 x64　·　Rust　·　[English](README.en.md)

用一个开关让整组应用断网，或展开进程列表，单独控制其中一个 PID。需要模拟短暂掉线时，设置恢复秒数，再按快捷键就能重复测试。

![NetGate 应用与进程、流量统计、英文界面和定时设置演示](docs/demo.gif)

演示使用虚构的应用名和示例数据。[中文主界面](docs/main.png) · [流量面板](docs/stats.png) · [英文界面](docs/english.png) · [定时与快捷键](docs/editor.png)

## 快速开始

1. 从仓库的 **Releases** 下载 `NetGate-1.0.0-win64.zip`，退出旧版并完整解压。保持 `WinDivert.dll`、`WinDivert64.sys` 与 `NetGate.exe` 在同一文件夹。
2. 运行 `NetGate.exe`，按 Windows 提示确认管理员权限。等扫描完成，按 **Ctrl+F** 搜索应用。
3. 用主行右侧开关阻断整组。点击应用名展开进程，子行开关只作用于这一次启动的进程。组内有例外时会显示部分断网。再次切换整组开关会清空例外。
4. 访问未缓存的新内容验证。已缓存的视频可能继续播放。若单个渲染进程没有联网，请检查实际负责网络的进程。

## 常用操作

| 目标 | 方法 |
| --- | --- |
| 短暂断网 | 点击“定时 · 限速”，输入 1 到 86400 秒，点“保存并立即断网”。0 表示手动恢复。保存的时长也用于下次整组开关和断网热键。 |
| 限制带宽 | 分别设置上传和下载的 B/s，0 为不限，最低 1 B/s。勾选“启用限速”，保存并应用。断网优先，恢复后继续原限速。 |
| 单独绑定快捷键 | 各应用有两个默认留空的组合键，分别切换整组断网和限速。可填写 Ctrl+Alt+G、Shift+F8 等。清空后保存即可解绑。 |
| 查看流量 | 主行和子行显示上传、下载速率。底部“流量统计”显示最近 60 次采样、各应用本次运行累计值，可手动清零。 |
| 后台运行 | 最小化默认收至托盘，左键恢复，右键退出。窗口关闭按钮直接退出。退出会解除实时断网和限速。 |
| 自定义界面 | 在“设置”切换简体中文或 English、选择主题色。界面始终为浅色。 |
| 检查更新 | 在设置填写公开仓库的 `xiaowu520-4127/NetGate`，可手动查询或开启启动检查。仅提示新版本，用户自行选择是否访问发布页。 |

## 运行边界

- 程序用 Windows 进程树和安装目录识别配套进程。WinDivert 处理能确认进程归属的 IPv4 / IPv6 TCP 和 UDP，也覆盖本机代理的回环连接。整组控制可叠加临时 Windows 筛选平台规则。外部共享服务、共享端口和受保护进程可能无法归属。请勿把它作为隔离不可信软件的唯一措施。
- 速率基于传输层有效载荷。限速按整包调度，极低速时会出现超时。统计包含回环和重传，代理的两端可分别记账，汇总可能高于网卡流量。首次采样、短连接和高负载时可能漏计。
- 旧版防火墙规则和其他系统策略独立生效，计时结束只解除本次实时阻断。旧规则可在选中对应应用后批量解除。`netgate-cli.exe` 用于兼容旧规则与自检。
- 启动时默认开启只读流量统计，需加载 WinDivert，可在设置关闭。会话统计只保留在内存，不记录数据包内容。配置与操作日志位于 `%APPDATA%\NetGate`，日志可能包含程序路径。更新检查默认关闭，启用时只向 [GitHub Releases 接口](https://docs.github.com/en/rest/releases/releases#get-the-latest-release) 查询指定公开仓库，不上传应用列表、日志或流量。
- 若加载驱动失败，检查解压目录和错误提示。请保留系统安全设置。不要同时运行多个版本。

## 从源码构建

使用 Windows x64、稳定版 Rust 和 Windows SDK。MSVC 环境请使用开发者终端。GNU 环境可将 w64devkit 放在用户目录下的 `tools\w64devkit`，运行 `.\build.ps1`。

```powershell
cargo test --locked
powershell.exe -NoProfile -NonInteractive -File tests\firewall-mock.ps1
cargo build --release --locked
```

将 `target\release` 内两个 EXE 与 `vendor` 中的 DLL、SYS 和许可文件一起分发。替换 WinDivert 组件后需从源码重新构建，同步完整性校验。可在编译前设置环境变量 `NETGATE_REPO` 为公开仓库名，预填新安装的更新来源。

[测试说明](docs/TESTING.md) · [WinDivert 2.2 文档](https://reqrypt.org/windivert-doc.html) · [WinDivert 2.2.2-A 源码](https://github.com/basil00/WinDivert/tree/v2.2.2) · [随附第三方许可](vendor/LICENSE)

WinDivert 组件采用 LGPLv3。该许可文件仅适用于对应的第三方组件。

