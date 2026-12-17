# Testing NetGate on Windows x64

## Local checks

Run from the source folder in a Rust developer shell. Close any other NetGate instance before testing global hotkeys.

```powershell
cargo test --locked
powershell.exe -NoProfile -NonInteractive -File tests\firewall-mock.ps1
```

The default suite checks grouping, PID reuse, scheduling, counters, timers, preferences, translations, hotkeys, filtering and simulated forwarding. The PowerShell suite uses mock firewall commands.

## Optional checks

- `cargo test --locked --lib public_release_endpoint -- --ignored` queries the public rust-lang/rust GitHub release endpoint.
- Set `NETGATE_TEST_APP` to the file name of a running app with local TCP connections. `cargo test --locked --lib local_app_snapshot_simulation -- --ignored --nocapture` reads a snapshot and simulates packet headers in memory.

## Isolated driver check

This test requires administrator approval and loads the bundled driver. Use a new, dedicated folder. Never rename an unrelated executable to a probe name. Close NetGate first.

```powershell
cargo build --locked --example netgate-check
$folder = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
Copy-Item vendor\WinDivert.dll,vendor\WinDivert64.sys $folder.FullName
foreach ($name in 'netgate-check.exe','netgate-probe.exe','netgate-helper.exe') {
    Copy-Item target\debug\examples\netgate-check.exe (Join-Path $folder.FullName $name)
}
Start-Process -FilePath (Join-Path $folder.FullName 'netgate-check.exe') -WorkingDirectory $folder.FullName -Verb RunAs -WindowStyle Hidden -Wait
Get-Content (Join-Path $folder.FullName 'result.txt')
```

The harness uses two loopback ports, two instances of the probe and a separate helper executable. Temporary WFP rules apply only to the copies. A successful report ends in `Ok(())`. The session ends when the harness exits. The test does not establish coverage for every proxy, protocol or Windows environment.
