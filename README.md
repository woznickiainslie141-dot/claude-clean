# Claude Clean

Windows 上的独立浏览器启动器、HTTP / SOCKS5 代理中继，以及可还原的系统环境设置工具。

[English](README.en.md) · [来源与第三方许可](THIRD_PARTY_NOTICES.md) · [MIT 许可证](LICENSE)

**你需要自己准备可用的代理。** 本项目不提供美国 IP、代理节点、账号或订阅。它可以按代理出口设置浏览器的时区和语言，但不能保证匿名、所有网络流量都经过代理，或账号不被限制。它与 Anthropic 没有隶属或合作关系。

## Windows 桌面版断线保护

桌面版有自己的保护入口和转发端口。适用于 Windows x64、Python 3.10+ 和官方 Claude MSIX 安装包。代理客户端可以自行选择。它需要在 `127.0.0.1` 提供无需认证的 HTTP CONNECT 端口，支持 HTTP 的混合端口也可以。

1. 把 `config.example.json` 复制为 `config.json`，将 `proxy` 改为自己的本机代理地址，例如 `http://127.0.0.1:7890`。先连接代理。默认将 `proxy_controller_port` 保持为 `null`，只监测监听进程和出口。若客户端提供兼容的 Clash/Mihomo 只读控制接口，可在本机填入实际端口。此模式要求控制接口由同一代理进程监听在 `127.0.0.1`，并能读取 `/configs`、`/proxies` 和 `/connections`；它会核验全局模式和固定节点。
2. 在项目目录用普通 PowerShell 运行 `.\desktop-guard.ps1 -Mode EnrollExit`。核对弹窗里的地址，确认后才在本机保存。登记与 Chrome 保护入口共用，已登记的出口会直接核对。此步骤只经代理查询 ipify，无需启动 Claude 或 Chrome，也无需管理员权限。
3. 将 `desktop-wfp.exe` 放在 `desktop-guard.ps1` 旁边。在 [GitHub Actions](https://github.com/woznickiainslie141-dot/claude-clean/actions/workflows/tests.yml) 选择与下载源码同一提交的成功构建，下载并解压 `desktop-guard-windows-x64`，或用 Visual Studio C++ Build Tools 和 Windows SDK 运行 `build-desktop-guard.bat` 自行构建。
4. 完全退出桌面版，运行 `.\desktop-guard.ps1 -Mode Install`，确认 Windows 管理员提示以安装持久出站拦截。此后，从开始菜单原图标打开时桌面版默认离线。
5. 日常运行 `.\desktop-guard.ps1 -Mode Open` 并保留守护窗口。核验通过后，Windows 每次会弹出一次管理员确认，只为本次会话放行一个专用本机 TCP 端口。桌面程序本身以普通用户权限运行。安装包更新后会重新核对程序路径。

守护会在监听进程退出或更换、检测到出口变化或核验失败时关闭转发、拒绝新连接并弹窗。启用兼容的控制接口后，还会按它报告的路由检查切换直连、节点变更和转发连接。没有控制接口时，客户端内部切换若未改变检测结果，就无法识别。两次出口采样之间仍可能发出请求，不同目的地也可能走不同的上游出口。守护进程退出后，Windows 收回临时放行，恢复后需完全退出桌面版再从保护入口启动。

桌面版网络规则拦截受管程序直接发出的 IPv4、IPv6 和 UDP 请求，包括直接向 DNS 服务器或其他本机代理连接。Electron 的网页请求通过显式 HTTP 代理，由代理解析域名。启动参数禁用 DNS 预取和 QUIC，并限制未代理的 WebRTC UDP。Windows 共享 DNS 服务代查、代理上游解析、独立虚拟机和包外工具各有自己的联网路径。

出口记录保存在本机 `state/web-exit.json`，配置和运行状态都排除在版本管理外。出口探测经本机代理 访问 ipify，检测站会看到该次代理请求的出口 IP。提交问题时可提供 Windows、Python 和代理客户端的版本及错误提示，请隐去账号、IP、订阅地址和本机路径。

| 操作 | PowerShell 命令 |
| --- | --- |
| 查看持久规则及当前有无临时放行 | `.\desktop-guard.ps1 -Mode Status` |
| 只经本机代理 核对登记出口 | `.\desktop-guard.ps1 -Mode CheckExit` |
| 主动更换可信出口时，先退出桌面版和 Chrome，再清除登记并重新确认 | 依次运行 `.\desktop-guard.ps1 -Mode ResetExit` 和 `.\desktop-guard.ps1 -Mode EnrollExit` |
| 不打开桌面版，用中立检测站核验一次专用转发并收回授权 | `.\desktop-guard.ps1 -Mode TestRelay` |
| 完全退出桌面版后，移除本项目的桌面规则 | `.\desktop-guard.ps1 -Mode Remove` |

## 使用本机代理打开原生 Chrome

**单一 IPv4 出口。** 受保护的原生 Chrome 默认要求网站看到已核验的 IPv4。当前集成的本机代理只能证明检测站看到的地址，无法核验远端代理对每个网站的出口。因此启动入口会在联网探测、启动浏览器或请求管理员权限之前弹窗并停止。重测、换节点或只在电脑上关闭 IPv6 均不能解除这一拦截。

如果你接受定期检测的局限，可在本机 `config.json` 中明确将 `web_require_verified_ipv4` 设为 `false`，使用下述监测模式。设为 `true` 或省略此项都会执行严格拦截。升级旧版本时，请先退出已打开的受保护 Chrome 和旧守护程序。

首次设置时，把 `config.example.json` 复制为 `config.json`，选择上述模式并填入自己的本机 HTTP CONNECT 代理。启动代理，保存工作并完全退出 Chrome，再双击 `proxy-web.bat`。首次启用防火墙保护需确认 UAC。可信出口已登记且检查通过时直接打开空白页，有异常会弹窗。查看本机监听状态可用 `proxy-web.bat -Mode Check`。

从旧公开版升级时，用 `proxy-web.bat` 更新捷径。如果原来启用了路由检查，将实际控制端口填到 `proxy_controller_port`。可保留原有本机出口登记。

守护经同一本机代理分别查询 ipify 的 IPv4、双栈和 IPv6 专用接口。首次确认后地址保存在本机。保持守护窗口开启，Chrome 会用专用端口转发。检测到监听进程或出口变化、核验失败时会断开并提醒。配置同进程的兼容控制接口后，还可检查全局固定节点和应用连接路径。仅 SOCKS5、远程代理地址和裸 TUN 目前无法直接用于这两个 Windows 守护入口；本项目独立浏览器和中继的 SOCKS5 支持见下文。

IPv6 专用探针超时会显示“独立 IPv6 未核验”。在监测模式下，默认允许仅登记了 IPv4 的会话继续，期间若首次测到 IPv6 就断开；此前已确认的 IPv6 消失、改变，或双栈与专用探针观察到不同 IPv6 时也会拦截。将本机 `config.json` 的 `web_require_ipv6` 设为 `true`，即可要求 IPv6 专用探针也通过才启动。使用 `proxy-web.bat -Mode CheckExit` 可经代理查看检测覆盖与登记是否一致，全程不打开浏览器、不登记地址。检测站的超时无法排除其他网站走 IPv6。

监测只覆盖本次转发连接和检测站看到的出口。控制接口能报告本机节点，但代理服务器之后的转发由代理提供方决定。需要重新登记出口时，先退出相关应用，再运行 `proxy-web.bat -Mode ResetExit` 并重新核对。

两次采样之间已经关闭的短连接，均不在此项核验范围内。

两次采样之间仍可能发出请求，检测站也只反映自己看到的出口。使用会强制改写浏览器代理的扩展或管理策略、其他浏览器或桌面应用时，这个转发端口无法覆盖其流量。普通 Chrome 图标不会单独启动守护程序。全局 TUN 可保持开启。

## 拔掉 USB 后在手机上保护 Claude

手机功能需要 Android 8 或以上版本、USB 调试，以及在手机本机开放兼容 Clash/Mihomo 控制接口的 VPN 客户端。在本机 `config.json` 填写 `android_vpn_package` 和 `android_controller_port`，然后连接已授权的手机，双击 `phone-vpn.bat`，选“启动手机独立守护”。监测使用固定远程节点。首次通过核验后，设备调试目录会保存节点和出口摘要。看到“已核验手机守护正在运行”后可以拔线。可用 Android SDK 35、JDK 和 `python android/build.py` 重建公开包里的守护组件。兼容性取决于手机上的 VPN 和调试权限。

守护在手机上读取代理状态，并经手机的 VPN 向 ipify 查询 IPv4 出口。检测到直连、节点或出口变化、VPN 消失或检测失败时，它会在手机上通知；若 Claude 的 Android 用户进程仍在运行（包括已切到后台），只对该应用请求强行停止。异常期间再次打开也会重新检查并停止。原节点和出口重新通过检查后恢复监测，需要使用时可自行打开应用。Wi-Fi、移动数据和其他应用继续按原设置运行。

路由轮询约一秒一次，出口查询完成后约五秒再查。网络超时、锁屏深度休眠和厂商后台限制可能增加延迟。重启手机或守护进程被系统回收后，需要重新连接 USB 启动。通知栏里此前留下的通知可能过期，可从电脑菜单查看实时心跳。主动更换节点时，先停止守护，运行 `python device_guard.py reset` 后再启动，重新登记可信出口。

## 安卓手机通过 USB 检查

安装 Android 平台工具并授权 USB 调试，设置上面的手机 VPN 参数后双击 `phone-vpn.bat`。默认只读检查 VPN 所属应用、锁定开关、手机检测流量与 Claude 的 IPv4 路由及当前节点。菜单可打开手机系统 VPN 设置。启用“始终开启 VPN”和“阻止未使用 VPN 的连接”会影响整部手机的应用。

可选的 USB 监测要求上述检查全部通过。电脑会让手机通过自己的网络向 ipify 查询 IPv4，每次监测都要确认可信出口。可选择只在电脑提醒，或在确认后允许异常时通过 USB 请求停止手机上的 Claude。拔线后电脑无法执行停止命令，手动重新打开应用也会结束停止状态。Android 系统的断线锁定可以独立工作，节点换出口则需要持续监测。检查和监测均不会启动目标应用。[Android VPN 说明](https://developer.android.com/develop/connectivity/vpn) · [ipify 检测接口](https://www.ipify.org/)

## 功能

如果只需要本机防直连，请在 `config.json` 中明确设置 `web_require_verified_ipv4` 为 `false`。然后在 Windows 开启手动本机 HTTP 代理，保存工作并完全退出 Chrome，双击 `protect-web.bat`。同意 UAC 后，工具先核对 Windows 防火墙的有效规则，再用原生 Chrome 打开空白窗口。浏览器继续使用自己的资料和登录状态。此入口无需 Python，不发起网站预检。

规则针对已安装的 `chrome.exe` 的所有窗口、所有协议及三个防火墙配置文件，阻止访问回环以外的 IPv4/IPv6 地址。代理掉线、系统代理被关闭或浏览器尝试直接联网时，网页可能显示网络错误。规则在浏览器关闭和系统重启后仍保留。查看状态用 `powershell -NoProfile -ExecutionPolicy Bypass -File .\web-guard.ps1 -Mode Status`。恢复正常出网前先退出 Chrome，再双击 `unprotect-web.bat`。适用于单一标准路径安装的 Google Chrome 和本机回环代理。

这层保护能约束 Chrome 自身发出的连接。代理客户端把流量分到 DIRECT、节点更换出口 IP、Windows 系统服务、其他浏览器、指纹内核和 Claude 桌面版都在规则范围之外。窗口能登录或通过检测也不能证明账号会得到怎样的处理。

- 以独立的浏览器资料目录启动 Chrome / Edge，保留自己的登录状态。
- 检测服务域名和 IP 查询服务看到的出口，提示地址或时区差异。
- 用浏览器调试协议设置页面时区和 locale；尝试限制非代理 WebRTC 流量。
- 将 HTTP 或 SOCKS5 上游转换为本机 HTTP 代理，支持用户名密码认证和远程目标域名解析。
- 可选修改 Windows 时区、区域格式、用户代理和代理环境变量，并从本机备份还原。
- 可选使用独立下载的 [fingerprint-chromium](https://github.com/adryfish/fingerprint-chromium)。指纹内核不是本项目开发的。

## 安装：第一次使用

需要 **Windows 10/11、Python 3.10+、Chrome 或 Edge**。Python 从 [python.org](https://www.python.org/downloads/windows/) 安装；请启用命令行访问。

1. 在本仓库选择 **Code → Download ZIP** 并解压，或使用 Git 克隆仓库。
2. 双击 `setup.bat`。它创建 `.venv` 并安装 `requirements.txt` 中的依赖，只在配置不存在时复制配置模板。
3. 用文本编辑器打开生成的 `config.json`，把 `proxy` 改成自己的代理地址。
4. 双击 `start.bat`。终端需要保持开启；关闭该独立浏览器后会结束本次会话。

默认配置 `http://127.0.0.1:7890` 只是常见的本地代理示例，该端口必须确实有你的代理客户端监听。下载包不含任何人的浏览器资料、代理订阅或已安装内核。

手动安装与运行：

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item config.example.json config.json  # 仅首次；已有配置不要覆盖
.\.venv\Scripts\python.exe claude_clean.py
```

### 代理配置

`config.json` 必须是合法 JSON，不能写注释。可使用以下任一种 `proxy` 值：

```json
"http://127.0.0.1:7890"
"socks5://127.0.0.1:1080"
"socks5h://127.0.0.1:1080"
"http://username:password@proxy.example.com:8080"
"socks5://username:password@proxy.example.com:1080"
```

上面是单独的值示例，不是完整配置文件。用户名和密码中的 `@`、`:`、`/` 等字符需进行 URL 编码，例如 `@` 写成 `%40`。不要把真实配置贴到公开 Issue。

本项目的 `socks5://` 和 `socks5h://` 都通过中继把目标域名交给 SOCKS5 服务器解析。代理服务器自身如果用域名表示，仍需本机解析。不支持 `socks4://` 和连接代理服务器本身使用 TLS 的 `https://` 上游；`http://` 上游仍可通过 CONNECT 访问 HTTPS 网站。HTTP Basic 和 SOCKS5 密码认证自身不提供传输加密，远程使用需有可信的受保护网络链路。

### 常用配置项

| 字段 | 默认 / 含义 |
|---|---|
| `proxy` | 自备上游代理；空值仅在明确传入 `--direct` 时用于直连 |
| `relay` | `auto`：无认证 HTTP 可以直连上游；SOCKS5 和有认证的上游使用中继。也可用 `always`；`never` 仅允许无认证 HTTP |
| `engine` | 示例默认 `chrome`，自动寻找系统 Chrome / Edge；`fpchrome` 用于可选内核；`auto` 优先搜索 `engines/` |
| `engine_path` | 可选，明确指定浏览器可执行文件完整路径。Windows 路径在 JSON 中用双反斜杠或正斜杠 |
| `locale` / `timezone` | 留空按查询结果选择；可显式设置，例如 `en-US` / `America/Los_Angeles` |
| `profile` | 默认 `claude`；仅支持英文字母、数字、下划线和连字符 |
| `fingerprint_seed` | `0` 表示首次生成并存入本机配置；仅可选指纹内核使用此值 |
| `start_urls` | 启动时打开的页面；示例为 Claude 新对话页 |
| `open_check_page` | 默认 `false`；启用后额外打开 CleanIP 网站 |

## 日常操作与检测

```powershell
.\.venv\Scripts\python.exe claude_clean.py --probe        # 出口 JSON；会访问外网
.\.venv\Scripts\python.exe claude_clean.py --dry-run      # 预检，不启动浏览器；会写本机配置/报告
.\.venv\Scripts\python.exe claude_clean.py --verify       # 临时无头浏览器检测；会访问外网
.\.venv\Scripts\python.exe claude_clean.py --engine chrome
.\.venv\Scripts\python.exe claude_clean.py --direct       # 明确直连：不更换 IP
```

`--verify` 只是在当次临时浏览器中的有限检查，不代表所有站点、iframe、worker 或后续浏览器版本都不会泄露信息。独立资料目录也是登录隔离，不是虚拟机或恶意软件隔离环境。

## 可选：同时调整 Windows 环境

只使用独立浏览器时不必做这一步。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\us-on.ps1 -DryRun
powershell -NoProfile -ExecutionPolicy Bypass -File .\us-on.ps1
```

也可以双击 `environment-on.bat`。若需要改系统时区，脚本会提示用**同一 Windows 账号**打开管理员 PowerShell 再运行。不要使用另一个管理员账号，否则会修改错误用户的代理设置。

此操作会：

1. 检查代理出口；检测失败时停止，不自动猜测美国时区。
2. 首次保存 `state/environment-backup.json`，后续执行不覆盖原始备份。
3. 启动仅监听 `127.0.0.1` 的 HTTP 中继，默认端口 `10800`。
4. 修改系统时区、当前用户区域格式为 `en-US`、Windows 用户代理，以及 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY`。

显示语言、键盘和 IPv6 绑定不修改。已有程序可能需要重开，部分程序也可能不遵循用户代理或环境变量。重启 Windows 后中继不会自动启动；如果仍要使用，重新执行切换脚本；否则及时还原代理设置。

还原：双击 `environment-off.bat`，或运行：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\us-off.ps1
```

备份仅适用于生成它的电脑和账号，请勿删除、共享或从旧版本直接复制。原始备份会保留；若要建立新基线，应先成功还原，再把旧备份移到安全位置。`-Timezone` 可指定 Windows 时区 ID；用 `Get-TimeZone -ListAvailable` 查询。可用 `-Port 10801` 更改中继端口。

## 可选：指纹内核

系统 Chrome / Edge 是默认选择。若确有需要，自行查看上游 [Releases](https://github.com/adryfish/fingerprint-chromium/releases)，选择 Windows x64 版本后执行：

```powershell
.\download-engine.ps1 -Version <上游版本号>
```

脚本从上游获取压缩包，校验 SHA256 后解压到 `engines/`，不会执行下载文件。上游没有提供校验值时必须传入从可信来源得到的 `-Sha256`，或自行核验后手动安装。下载不代表自动更新，版本选择和后续更新由使用者负责。

把 `engine` 设置为 `fpchrome`，`engine_path` 设置为脚本输出的 `chrome.exe` 路径。不同大版本建议使用不同的 `profile` 名称，避免资料格式不兼容。再分发该内核须保留它及 Chromium 第三方组件的许可；本仓库不分发内核二进制。

## 数据、来源和限制

- 本地敏感数据：`config.json`、`profiles/`、`state/`、`state.json`、`relay.json` 和 `last_report.txt`。已被 `.gitignore` 排除；手动 ZIP 打包仍需自行排除它们。
- 预检会访问 `claude.ai`、`api.anthropic.com`、`platform.claude.com`、`ip-api.com`、`ipwho.is`、`ipapi.co`。IP 查询服务会收到出口 IP；`ip-api.com` 的免费端点为 HTTP 明文。`--verify` 还会尝试 Google STUN，`--check` 会打开 CleanIP。无自建遥测服务器。
- 本机中继和浏览器调试端口只供本机使用。本机其他程序仍可能连接这些端口；不应将它们暴露到局域网或公网。
- IP 地理库、运营商关键词和内置地区列表只是粗略提示，不是服务商的官方判断。同一国家的两个 IP 不能证明同一节点。请以 [Anthropic 官方地区说明](https://www.anthropic.com/supported-countries) 和服务条款为准。
- 本项目从 DSH 辅助生成的个人脚本整理，来源与参考关系见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。公开版专注 Windows 核心流程；私人诊断工具和手机支付相关笔记未纳入。

## 测试与故障排查

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe claude_clean.py --selftest
.\.venv\Scripts\python.exe claude_clean.py --selftest-cdp
```

前两项只用本机回环网络；第三项启动临时无头浏览器并在本地页面验证时区和 locale，不读取个人浏览器资料。发布验证记录见 [VALIDATION.md](VALIDATION.md)。

| 问题 | 处理 |
|---|---|
| 缺少 Python / 模块 | 安装 Python 后重跑 `setup.bat`；使用 `.venv` 中的 Python |
| 代理连接失败 | 确认客户端已启动、端口及协议正确，检查 `--probe` 结果 |
| SOCKS5 认证失败 | 检查账号密码、URL 编码及服务器允许的认证方式 |
| 不同域名出口不同 | 检查客户端分流；`clash-snippet.yaml` 是需合并的规则示例 |
| 找不到浏览器 | 在 `engine_path` 指定真实可执行文件路径 |
| 浏览器马上退出 | 关闭使用同一个 `profile` 的旧窗口，或为新版本设置新资料目录 |
| 中继状态过期 / 端口占用 | 先还原，确认端口空闲后重新切换；不要停止不明进程 |
| 切换后系统网络异常 | 执行 `environment-off.bat`，重开相关程序 |

提交问题时只提供脱敏后的错误信息；不要上传 Cookies、完整配置、浏览记录或系统备份。
