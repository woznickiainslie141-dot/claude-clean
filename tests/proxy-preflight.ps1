#Requires -Version 5.1
# SPDX-License-Identifier: MIT
# Offline. All launch, dialog and firewall actions are recorded in memory.
$ErrorActionPreference = 'Stop'
$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'proxy-web.ps1'
$tempDir = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
try {
    Copy-Item -LiteralPath $source -Destination $tempDir.FullName
    Copy-Item -LiteralPath (Join-Path (Split-Path -Parent $source) 'web-egress.ps1') -Destination $tempDir.FullName
    $config = Join-Path $tempDir 'config.json'
    Set-Content -LiteralPath $config -Value '{"proxy":"http://127.0.0.1:7890","web_require_verified_ipv4":false}'
    . (Join-Path $tempDir 'proxy-web.ps1')

    function Test-ListenerOwnership {
        $listener = [Net.Sockets.TcpListener]::new([ipaddress]::Loopback,0)
        $listener.Start()
        try {
            $testPort = $listener.LocalEndpoint.Port
            if ((Get-ProxyListenerOwner $testPort) -ne $PID -or -not (Test-ClientReady $testPort)) {
                throw 'Expected an ordinary loopback listener to be detected.'
            }
        } finally { $listener.Stop() }
        if (Test-ClientReady $testPort) { throw 'Stopped listener reported healthy.' }
    }
    Test-ListenerOwnership

    function Test-ControllerSelection {
        function Get-NetTCPConnection {
            param($State,$LocalPort)
            switch ($LocalPort) {
                7890 { [pscustomobject]@{LocalAddress='127.0.0.1'; OwningProcess=98} }
                8500 { [pscustomobject]@{LocalAddress='0.0.0.0'; OwningProcess=98} }
                9100 { [pscustomobject]@{LocalAddress='127.0.0.1'; OwningProcess=99} }
                9200 { [pscustomobject]@{LocalAddress='127.0.0.1'; OwningProcess=98} }
            }
        }
        $plain = @(Get-GuardProxyArgs 7890 ([pscustomobject]@{}))
        if (($plain -join ' ') -ne '--upstream 7890 --worker-pid 98') { throw 'Generic proxy should need no controller.' }
        $advanced = @(Get-GuardProxyArgs 7890 ([pscustomobject]@{proxy_controller_port=9200}))
        if (($advanced -join ' ') -ne '--upstream 7890 --worker-pid 98 --controller 9200') { throw 'Configured controller ignored.' }
        foreach ($bad in @(7890,8500,9100,'9200')) {
            $failed = $false
            try { $null = Get-GuardProxyArgs 7890 ([pscustomobject]@{proxy_controller_port=$bad}) } catch { $failed = $true }
            if (-not $failed) { throw 'Invalid controller accepted.' }
        }
        Write-Host 'Generic proxy and explicitly configured controller OK'
    }
    Test-ControllerSelection

    function Test-ExistingBrowser {
        . (Join-Path (Split-Path -Parent $source) 'web-guard.ps1')
        $target = 'C:\Fixture\chrome.exe'
        function Get-Process { return $true }
        function Get-CimInstance { return [pscustomobject]@{ExecutablePath=$target; CommandLine=$line} }
        function Check-Proxy([int]$expectedPort) {
            if ($expectedPort -ne 7890 -or -not $systemProxyMatches) { throw 'System proxy differs.' }
        }
        foreach ($item in @(
            @{Tail=''; System=$true; Allowed=$true},
            @{Tail=''; System=$false; Allowed=$false},
            @{Tail=' --proxy-server=http://127.0.0.1:7890'; Allowed=$true},
            @{Tail=' "--proxy-server=http://127.0.0.1:7890"'; Allowed=$true},
            @{Tail=' --proxy-server="http://127.0.0.1:7890"'; Allowed=$true},
            @{Tail=' --proxy-server="http://127.0.0.1:7891"'; System=$true; Allowed=$false},
            @{Tail=' --proxy-server=http://127.0.0.1:7890 --no-proxy-server'; Allowed=$false},
            @{Tail=' --proxy-server=http://127.0.0.1:7890 --proxy-server=direct://'; Allowed=$false}
        )) {
            $line = $target + $item.Tail
            $systemProxyMatches = $item.System
            $allowed = $true
            try { Assert-RunningChromeProxy $target 7890 } catch { $allowed = $false }
            if ($allowed -ne $item.Allowed) { throw "Existing Chrome proxy check failed for $line" }
        }
        Write-Host 'Existing native Chrome proxy settings OK'
    }
    Test-ExistingBrowser

    function Assert-OrdinarySession {}
    function Test-ClientReady([int]$port) {
        if ($port -ne 7890) { throw 'Unexpected proxy port.' }
        if ($script:readiness.Count) { $script:ready = $script:readiness.Dequeue() }
        return $script:ready
    }
    function Get-ExistingGuard { return $script:installed }
    function Start-ExitGuard([int]$port) { $script:events.Add("exit-guard$port") }
    function Confirm-WebAction($message) {
        if (-not $script:answers.Count) { throw 'Unexpected dialog.' }
        $script:events.Add('ask')
        return $script:answers.Dequeue()
    }
    $guard = {
        param($Mode,$LocalProxyPort)
        $script:events.Add("guard-$Mode$LocalProxyPort")
        if ($Mode -eq 'Status' -and $script:badRule) { throw 'Invalid firewall rule.' }
    }

    function Test-LaunchCase($label,$guardAtStart,[bool[]]$responses,
            [bool[]]$samples,$badRule,$errorPattern,$expected,$launchMode = 'Open') {
        $Mode = $launchMode
        $script:installed = $guardAtStart
        $script:badRule = $badRule
        $script:ready = $false
        $script:answers = [Collections.Generic.Queue[bool]]::new()
        foreach ($value in $responses) { $script:answers.Enqueue($value) }
        $script:readiness = [Collections.Generic.Queue[bool]]::new()
        foreach ($value in $samples) { $script:readiness.Enqueue($value) }
        $script:events = [Collections.Generic.List[string]]::new()
        $failure = $null
        try { Invoke-CheckedLaunch } catch { $failure = $_.Exception.Message }
        if (($errorPattern -and $failure -notlike $errorPattern) -or (-not $errorPattern -and $failure) -or
            $script:answers.Count -or ($script:events -join ',') -ne $expected) {
            throw "$label failed. Events: $($script:events -join ','). Error: $failure"
        }
        Write-Host "$label OK"
    }
    Test-LaunchCase 'Missing client' $false @() @($false) $false '*7890*' ''
    Test-LaunchCase 'Install guard and launch' $false @($true) @($true,$true) $false '' 'ask,guard-On,guard-Status,exit-guard7890'
    Test-LaunchCase 'Decline guard' $false @($false) @($true) $false '' 'ask'
    Test-LaunchCase 'Altered guard' $true @() @($true) $true '*Invalid firewall*' 'guard-Status'
    Test-LaunchCase 'Proxy drops before launch' $true @() @($true,$false) $false '*代理已停止*' 'guard-Status'
    Test-LaunchCase 'Healthy launch without dialog' $true @() @($true) $false '' 'guard-Status,exit-guard7890'
    Test-LaunchCase 'Client check before elevation' $false @() @($true) $false '' '' 'ClientOnly'
    foreach ($inputJson in @('{"web_require_verified_ipv4":true}','{}','{"web_require_verified_ipv4":"false"}','[]','{')) {
        Set-Content -LiteralPath $config -Value $inputJson
        foreach ($entry in 'Open','ClientOnly','CheckExit') {
            Test-LaunchCase "Unverified egress $entry" $true @() @() $false '*Chrome*' '' $entry
        }
    }
    Remove-Item -LiteralPath $config
    Test-LaunchCase 'Missing config stops launch' $true @() @() $false '*Chrome*' ''

    # Exercise the actual low-level entry points, replacing the modal UI in this fixture.
    Copy-Item -LiteralPath (Join-Path (Split-Path -Parent $source) 'web-guard.ps1') -Destination $tempDir.FullName
    Add-Content -Encoding UTF8 -LiteralPath (Join-Path $tempDir 'web-egress.ps1') -Value @'
function Assert-WebEgressPolicy([switch]$ShowWarning) {
    if ($ShowWarning -and (Get-WebEgressBlockReason)) { throw 'Fixture recorded egress warning.' }
    throw 'Missing strict egress warning.'
}
'@
    foreach ($arguments in @(
        @{Mode='CheckEgress'}, @{Mode='Open'}, @{Mode='Open'; LocalProxyPort=7890; WaitForGuardedChrome=$true}
    )) {
        $failure = ''
        # A deliberately mismatched SID also prevents any real firewall or browser action on regression.
        try { & (Join-Path $tempDir 'web-guard.ps1') @arguments -CallerSid 'fixture' }
        catch { $failure = $_.Exception.Message }
        if ($failure -ne 'Fixture recorded egress warning.') { throw "Raw entry missed warning: $failure" }
    }
    Write-Host 'Basic and monitored browser entry points request warning before launch OK'
} finally {
    foreach ($name in 'config.json','proxy-web.ps1','web-egress.ps1','web-guard.ps1') {
        $file = Join-Path $tempDir $name
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
    }
    Remove-Item -LiteralPath $tempDir.FullName
}
