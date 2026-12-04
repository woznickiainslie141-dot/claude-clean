# Claude Clean

A Windows isolated-browser launcher and local HTTP/SOCKS5 relay, with optional reversible Windows environment settings.

[中文文档](README.md) · [MIT license](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)

**Bring your own proxy.** This project does not provide US IP addresses, accounts or subscriptions. It does not guarantee anonymity or protection from account restrictions, and is not affiliated with Anthropic.

## Quick start

### Windows desktop application

The desktop guard supports Windows x64, Python 3.10+ and the official Claude MSIX package. Use any local proxy client with an unauthenticated HTTP CONNECT listener on `127.0.0.1`. A mixed port that supports HTTP also works.

1. Copy `config.example.json` to `config.json` and set `proxy` to your local HTTP proxy. Leave `proxy_controller_port` at `null` for listener and exit monitoring. For additional route checks, set it to a compatible Clash/Mihomo controller port on `127.0.0.1`, owned by the same process as the proxy listener. Its `/configs`, `/proxies` and `/connections` endpoints must be readable. This mode checks global routing and a fixed remote node.
2. From ordinary PowerShell, run `.\desktop-guard.ps1 -Mode EnrollExit`. Confirm the expected exit when prompted. This uses the same local record as the Chrome guard. Enrollment requires neither app to be running and needs no administrator rights.
3. Place `desktop-wfp.exe` beside `desktop-guard.ps1`. Extract `desktop-guard-windows-x64` from a successful [Actions build](https://github.com/woznickiainslie141-dot/claude-clean/actions/workflows/tests.yml) for the same commit as your source, or run `build-desktop-guard.bat` with Visual Studio C++ Build Tools and a Windows SDK.

Fully quit the desktop app and run `.\desktop-guard.ps1 -Mode Install` from ordinary PowerShell. Its persistent Windows Filtering Platform rules block outbound connections for the package identity and packaged executables. Launch with `-Mode Open` and keep the guard window open. Each session needs one UAC confirmation for a temporary exception to its dedicated loopback TCP relay. The desktop app runs without elevation. Launching normally from the Start menu leaves it offline while the default block is installed.

The relay cuts open tunnels, rejects new connections and alerts on listener loss or replacement, detected exit changes, or failed verification. With a compatible controller configured, it also checks the reported route and node. Without a controller, an internal mode change with the same observed exit may go undetected. Losing the relay or permit process revokes the exception. Quit the app and reopen from the guarded launcher after recovery. Sampling and destination-specific routing limit what exit checks can establish.

Electron sends web destination names to the explicit proxy and starts with DNS prefetch and QUIC disabled and non-proxied WebRTC UDP restricted. The app filters block direct IPv4, IPv6, UDP, TCP/UDP DNS and alternate local proxies. Shared Windows DNS services, the proxy's own DNS, VM guests and external tools have separate network paths.

Use `-Mode Status` to check the rules, `-Mode CheckExit` to compare the observed exit against the local record, `-Mode TestRelay` to exercise a temporary relay, or `-Mode Remove` to remove the desktop policy after quitting it. To deliberately enroll a different exit, quit the desktop app and Chrome, then run `-Mode ResetExit` and `-Mode EnrollExit`.

The config and exit record in `state/web-exit.json` stay in local, Git-ignored files. Exit checks contact ipify through the configured proxy, so the probe sees that request's public IP. When reporting an issue, share versions and the error message with account details, addresses, subscription URLs and local paths removed.

### Native Chrome

**Single verified IPv4 for protected native Chrome.** The default setting requires a guarantee about the source IPv4 used for every website. The current proxy integration can verify only the addresses seen by its probes. The protected launchers therefore show a warning and stop before a network probe, a browser launch or elevation. Rechecking the node or disabling IPv6 locally cannot establish the upstream forwarding policy.

To opt into periodic monitoring, explicitly set `web_require_verified_ipv4` to `false` in `config.json`. A missing setting or a value of `true` keeps the strict policy. When upgrading, quit any guarded Chrome session and its old monitor first.

For monitored browsing, configure your loopback HTTP CONNECT proxy as above, fully quit Chrome and run `proxy-web.bat`. First-time firewall setup needs administrator approval. The guard checks the listener and measures IPv4, dual-stack and IPv6-only exits through the proxy using ipify. Confirm a trusted address at first enrollment, and keep the guard window running. The relay cuts existing and new connections if the listener or measured exit changes or a check fails. A compatible controller enables checks of routing changes and sampled connections. TUN-only and SOCKS5-only clients need a local HTTP listener for the Windows guards. The separate browser launcher and relay described below support SOCKS5.

When upgrading, point your shortcut to `proxy-web.bat`. If you previously used route checks, copy your actual controller port to `proxy_controller_port`. Existing local exit enrollment can be reused.

A timed-out IPv6-only query stays unknown. An IPv4-only enrollment can continue by default. A newly observed IPv6, or loss or change of a previously enrolled IPv6, trips the guard. Set `web_require_ipv6` to `true` to require IPv6 verification. Use `proxy-web.bat -Mode Check` for local status, `-Mode CheckExit` for exit measurements, or `-Mode ResetExit` after quitting the guarded apps to deliberately forget the enrollment.

For Android, set `android_vpn_package` and `android_controller_port` in your local config. These features need a VPN with a compatible local Clash/Mihomo controller and a fixed remote node. Connect an authorized Android 8+ device over USB and open `phone-vpn.bat`. The on-device monitor saves two digests and continues checking after unplugging USB, with a phone alert and a request to stop only the running target app on a mismatch. Re-arm after reboot. The USB monitor additionally requires always-on VPN, lockdown and matching VPN routes for the probe and target app. Use `python device_guard.py reset` after stopping the monitor to deliberately re-enroll, or rebuild its DEX jar with Android SDK 35, a JDK and `python android/build.py`.

For basic loopback-only firewall protection, explicitly set `web_require_verified_ipv4` to `false` in `config.json`, enable a manual loopback HTTP proxy in Windows, fully quit Chrome and run `protect-web.bat`. It installs and verifies a persistent outbound Windows Firewall rule for the installed Chrome executable, then opens a blank window with its normal profile. This entry point does not probe any website. It affects all windows of that Chrome installation. If the proxy disappears or Chrome tries to connect directly, non-loopback connections are blocked. Quit Chrome and run `unprotect-web.bat` to remove this rule. Check the effective policy with `web-guard.ps1 -Mode Status`. This requires a single standard Chrome installation and an enabled Windows firewall. The proxy client's own routing and changes to its exit IP, OS services and desktop applications are outside this rule's scope.

1. Install Python 3.10+ and Chrome or Edge on Windows 10/11.
2. Download and extract this repository. Run `setup.bat` to create `.venv`, install dependencies, and create `config.json` if absent.
3. Edit `proxy` in `config.json`. The example `http://127.0.0.1:7890` requires your own local proxy client listening there.
4. Run `start.bat`. Keep its terminal running while using the isolated browser.

Supported upstreams: `http://`, `socks5://`, `socks5h://`, optionally with URL-encoded username/password credentials. Both SOCKS schemes resolve destination hostnames at the proxy. The proxy server's own hostname may still be resolved locally. SOCKS4 and TLS connections to HTTPS proxy servers are not implemented. HTTP CONNECT still carries HTTPS website traffic.

In `relay: "auto"` mode, SOCKS5 and authenticated upstreams use a loopback HTTP relay. Unauthenticated HTTP upstreams can be used directly. `always` forces the relay; `never` is allowed only for unauthenticated HTTP. HTTP Basic and SOCKS5 password authentication do not themselves encrypt the proxy connection; protect remote links appropriately.

```powershell
.\.venv\Scripts\python.exe claude_clean.py --probe
.\.venv\Scripts\python.exe claude_clean.py --dry-run
.\.venv\Scripts\python.exe claude_clean.py --verify
.\.venv\Scripts\python.exe claude_clean.py --direct
```

`--dry-run` makes network probes and writes local configuration/state/report files, but does not launch a browser. `--direct` explicitly uses the existing direct connection and does not change your IP. An empty or invalid proxy configuration must not silently fall back to direct browsing.

The default example uses system Chrome/Edge (`engine: "chrome"`). Set `engine_path` if automatic discovery fails. Use a separate `profile` name for incompatible browser versions. Browser profiles isolate login data, not malicious software. Browser flags and CDP overrides may not cover workers, every frame or all traffic.

## Optional Windows settings

Run `environment-on.bat`, or preview with:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\us-on.ps1 -DryRun
```

The script probes the exit, saves the initial settings to `state/environment-backup.json`, starts a loopback HTTP relay, and changes the system timezone, user culture to `en-US`, user proxy and proxy environment variables. It does not change display language, keyboard layouts or IPv6 bindings. An unknown exit/timezone stops the operation instead of guessing. `-Timezone` accepts a supported IANA name or a Windows timezone ID; `-Port` selects the relay port.

Timezone changes may require administrator PowerShell **under the same Windows account**. Restart applications to pick up settings. Restore with `environment-off.bat`. Backups are specific to the originating machine/account and are never shipped. The relay does not auto-start after reboot: rerun the on script or restore the settings. Some applications ignore user proxy settings entirely.

## Optional fingerprint-chromium

Review the upstream [releases](https://github.com/adryfish/fingerprint-chromium/releases), choose a Windows x64 version and run `download-engine.ps1 -Version <version>`. The downloader verifies a SHA256 digest from release metadata or the explicit `-Sha256` argument, checks archive paths, and extracts without executing the software. If upstream supplies no digest, obtain a trusted hash or install manually after verification. Set `engine: "fpchrome"` and the installed `engine_path`. Browser binaries are not bundled and are not covered by this project's MIT license; upstream and Chromium component notices apply.

## Privacy and limitations

Never publish `config.json`, `profiles/`, `state/`, `state.json`, `relay.json`, or `last_report.txt`. `.gitignore` excludes them from Git, but does not sanitize manually created archives. Local applications can still access loopback relay/debugging ports.

Probes contact Claude/Anthropic trace endpoints and `ip-api.com`, `ipwho.is`, `ipapi.co`; those services receive the exit IP. The free ip-api endpoint is plain HTTP. Browser verification attempts Google STUN; optional `--check` opens CleanIP. There is no project-operated telemetry endpoint. These checks cannot establish account safety or eligibility; use the service's official rules. Same-country IP addresses do not prove a shared route.

## Testing

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe claude_clean.py --selftest
.\.venv\Scripts\python.exe claude_clean.py --selftest-cdp
```

Protocol tests use loopback only. The CDP smoke test starts a temporary headless browser on a local page. See [VALIDATION.md](VALIDATION.md) for tested scope. Only share redacted diagnostics when reporting problems.
