#Requires -Version 5.1
# SPDX-License-Identifier: MIT
[CmdletBinding()]
param([ValidateSet('Open','ClientOnly','Check','CheckExit','ResetExit')][string]$Mode = 'Open')

$ErrorActionPreference = 'Stop'
$guard = Join-Path $PSScriptRoot 'web-guard.ps1'
. (Join-Path $PSScriptRoot 'web-egress.ps1')

function Confirm-WebAction([string]$message) {
    Add-Type -AssemblyName System.Windows.Forms
    $answer = [Windows.Forms.MessageBox]::Show($message, 'Chrome 启动前检查', 'YesNo', 'Question', 'Button2')
    return $answer -eq [Windows.Forms.DialogResult]::Yes
}

function Assert-OrdinarySession {
    $user = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if ($user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw '请从普通桌面双击启动入口。只有设置防火墙时需要管理员权限。'
    }
}

function Get-ProxyListenerOwner([int]$port) {
    $listeners = @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue |
        Where-Object LocalAddress -in @('127.0.0.1','0.0.0.0','::','::ffff:127.0.0.1'))
    $owners = @($listeners.OwningProcess | Where-Object { $_ -gt 0 } | Select-Object -Unique)
    if ($owners.Count -eq 1) { return [int]$owners[0] }
}

function Test-ClientReady([int]$port) {
    if (-not (Get-ProxyListenerOwner $port)) { return $false }
    $socket = [Net.Sockets.TcpClient]::new()
    try { return $socket.ConnectAsync([ipaddress]::Loopback,$port).Wait(500) }
    catch { return $false }
    finally { $socket.Dispose() }
}

function Get-ExistingGuard {
    try { return Get-NetFirewallRule -Name 'ClaudeClean.NativeChrome.LoopbackOnly.v1' -PolicyStore ActiveStore -ErrorAction Stop }
    catch {
        if ($_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound_*,Get-NetFirewallRule') { return }
        throw
    }
}

function Resolve-ProxyControllerPort([int]$workerPid, [int]$upstream, $cfg) {
    $setting = $cfg.PSObject.Properties['proxy_controller_port']
    if (-not $setting -or $null -eq $setting.Value) { return }
    $port = $setting.Value
    if (($port -isnot [int] -and $port -isnot [long]) -or $port -lt 1 -or $port -gt 65535 -or $port -eq $upstream) {
        throw 'config.json 的 proxy_controller_port 应为与代理端口不同的 1 到 65535 的整数，或 null。'
    }
    $local = @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -eq '127.0.0.1' -and $_.OwningProcess -eq $workerPid })
    if (-not $local.Count -or (Get-ProxyListenerOwner $port) -ne $workerPid) {
        throw '控制端口必须由同一本机代理进程在 127.0.0.1 上监听。'
    }
    return [int]$port
}

function Get-GuardProxyArgs([int]$port, $cfg) {
    $owner = Get-ProxyListenerOwner $port
    if (-not $owner) { throw '无法唯一识别本机代理的监听进程。' }
    $controller = Resolve-ProxyControllerPort $owner $port $cfg
    '--upstream', $port, '--worker-pid', $owner
    if ($controller) { '--controller', $controller }
}

function Start-ExitGuard([int]$port, [bool]$requireIPv6 = $false, [switch]$CheckOnly, $Config) {
    if (-not $CheckOnly -and (Get-Process -Name chrome -ErrorAction SilentlyContinue)) {
        throw '请保存工作、完全退出 Chrome（包括后台进程），再启动受出口保护的会话。'
    }
    $proxyArgs = @(Get-GuardProxyArgs $port $Config)
    $python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $python)) { $python = (Get-Command python.exe -ErrorAction Stop).Source }
    $options = @()
    if ($requireIPv6) { $options += '--require-ipv6' }
    if ($CheckOnly) { $options += '--check' }
    else { Write-Host '本窗口负责持续核验代理和出口。关闭窗口会中断受保护会话的代理连接。' }
    & $python -B (Join-Path $PSScriptRoot 'exit_guard.py') @proxyArgs @options
    if ($LASTEXITCODE -eq 20) { throw [System.OperationCanceledException]::new('出口保护已显示具体原因。') }
    if ($LASTEXITCODE -ne 0) { throw '出口检查未通过，请查看上方提示。' }
}

function Invoke-CheckedLaunch {
    if ($Mode -eq 'ResetExit') {
        if (Get-Process -Name chrome,Claude -ErrorAction SilentlyContinue) { throw '请先完全退出 Chrome 和桌面版。' }
        $pin = Join-Path $PSScriptRoot 'state\web-exit.json'
        if ((Test-Path -LiteralPath $pin) -and (Confirm-WebAction '忘记 Chrome 和桌面版共用的可信出口？下次须重新核对并确认。')) {
            Remove-Item -LiteralPath $pin
        }
        return
    }
    if ($Mode -ne 'Check') { Assert-WebEgressPolicy }
    else {
        $reason = Get-WebEgressBlockReason
        if ($reason) { Write-Host $reason }
    }
    $cfg = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $PSScriptRoot 'config.json') | ConvertFrom-Json
    if ([string]$cfg.proxy -notmatch '^http://127\.0\.0\.1:([0-9]{1,5})/?$') { throw '此入口需要在 config.json 设置本机 HTTP 代理，例如 http://127.0.0.1:7890。' }
    $port = [int]$Matches[1]
    if ($port -lt 1 -or $port -gt 65535) { throw 'config.json 的代理端口无效。' }
    if ($Mode -eq 'Check') {
        $ready = Test-ClientReady $port
        $guardState = '未启用'
        if (Get-ExistingGuard) { & $guard -Mode Status; $guardState = '已核验' }
        Write-Host "本机代理端口 $port 就绪=$ready，Chrome 断线保护=$guardState"
        return
    }
    $requireIPv6 = $cfg.web_require_ipv6
    if ($cfg.PSObject.Properties['web_require_ipv6'] -and $requireIPv6 -isnot [bool]) {
        throw 'web_require_ipv6 必须为 true 或 false。'
    }
    if ($Mode -eq 'CheckExit') {
        if (-not (Test-ClientReady $port)) { throw '本机代理未就绪。' }
        Start-ExitGuard $port ([bool]$requireIPv6) -CheckOnly -Config $cfg
        return
    }

    if (-not (Test-ClientReady $port)) {
        throw "本机 HTTP 代理端口 $port 未就绪。请先连接自己的代理客户端。"
    }
    if ($Mode -eq 'ClientOnly') { return }
    Assert-OrdinarySession

    if (-not (Get-ExistingGuard)) {
        if (-not (Confirm-WebAction 'Chrome 断线保护尚未启用。现在启用吗？首次启用前请保存工作并完全退出 Chrome。Windows 随后会请求管理员权限。')) { return }
        & $guard -Mode On
    }
    & $guard -Mode Status
    if (-not (Test-ClientReady $port)) { throw '启动前本机代理已停止。请检查客户端。' }
    Start-ExitGuard $port ([bool]$requireIPv6) -Config $cfg
}

if ($MyInvocation.InvocationName -ne '.') {
    try { Invoke-CheckedLaunch }
    catch {
        if ($Mode -in @('Open','ClientOnly') -and $_.Exception -isnot [System.OperationCanceledException]) {
            Add-Type -AssemblyName System.Windows.Forms
            [void][Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Chrome 启动检查', 'OK', 'Warning')
        }
        throw
    }
}
