# IT-454L | Question 4 | CyberOps Decentralized Policy Framework
# Run with Windows PowerShell 5.1 as an administrator on Member 4's laptop.
# Authorized lab LAN only. No credentials are stored. Maintenance is opt-in.
[CmdletBinding()]
param(
    [switch]$RunMaintenance,
    [string[]]$LinuxTargets = @()
)

$ErrorActionPreference = 'Stop'
$targets = @('192.168.88.10','192.168.88.11','192.168.88.12','192.168.88.13')
$ports = @(80,3389,22,8291)
foreach ($ip in $LinuxTargets) {
    if ($ip -notin $targets) { throw "Linux target outside the prescribed lab matrix: $ip" }
}
$runId = Get-Date -Format 'yyyyMMdd-HHmmss'
$reportDir = Join-Path $env:USERPROFILE "CyberOps-Q4\$runId"
New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
$localIPs = @(Get-NetIPAddress -AddressFamily IPv4 | Select-Object -ExpandProperty IPAddress)

function Test-LabTcp {
    param([string]$TargetIP, [int]$Port)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($TargetIP, $Port)
        if ($task.Wait(1500) -and $client.Connected) { return 'Reachable' }
        return 'Not reachable (timeout/filtered)'
    } catch {
        return 'Not reachable (refused/error)'
    } finally {
        $client.Dispose()
    }
}

# Runs locally for Member 4, or on another Windows endpoint via WinRM.
$windowsAudit = {
    param([bool]$DoMaintenance, [string]$AuditRunId)
    $ErrorActionPreference = 'Stop'
    $os = Get-CimInstance Win32_OperatingSystem
    $rdp = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore |
        Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction)
    $rdpRules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Name 'RemoteDesktop*' -ErrorAction SilentlyContinue)
    $portRules = @(Get-NetFirewallPortFilter -PolicyStore ActiveStore |
        Where-Object { '3389' -in @($_.LocalPort) } |
        Get-NetFirewallRule -ErrorAction SilentlyContinue)
    $rules = @( (@($rdpRules) + @($portRules)) |
        Sort-Object Name -Unique |
        ForEach-Object {
            $rule = $_
            $pf = @($rule | Get-NetFirewallPortFilter)
            $af = @($rule | Get-NetFirewallAddressFilter)
            [pscustomobject]@{
                Name = $rule.Name
                DisplayName = $rule.DisplayName
                Enabled = [string]$rule.Enabled
                Direction = [string]$rule.Direction
                Action = [string]$rule.Action
                Profile = [string]$rule.Profile
                Protocol = @($pf | ForEach-Object { [string]$_.Protocol })
                LocalPort = @($pf | ForEach-Object { $_.LocalPort })
                RemoteAddress = @($af | ForEach-Object { $_.RemoteAddress })
            }
        })
    $listeners = @(Get-NetTCPConnection -State Listen -LocalPort 3389 -ErrorAction SilentlyContinue |
        Select-Object LocalAddress, LocalPort, OwningProcess)

    $maintenanceStatus = 'Skipped (audit-only)'
    $exitCode = $null
    $defragOutput = ''
    $logPath = $null
    if ($DoMaintenance) {
        try {
            if (-not (Test-Path 'C:\')) { throw 'C: volume not found.' }
            $dir = 'C:\ProgramData\CyberOpsLab'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $candidate = Join-Path $dir "defrag-$AuditRunId.txt"
            # /O selects the media-appropriate optimization; /U /V give evidence.
            # Do not force traditional defragmentation on SSDs.
            $oldPreference = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                $defragOutput = (& defrag.exe C: /O /U /V 2>&1 | Out-String)
                $exitCode = $LASTEXITCODE
            } finally {
                $ErrorActionPreference = $oldPreference
            }
            $maintenanceStatus = if ($exitCode -eq 0) { 'Completed (exit code 0)' } else { 'Failed (nonzero exit code)' }
            @("Timestamp: $(Get-Date -Format o)", "Computer: $env:COMPUTERNAME",
              'Command: defrag C: /O /U /V', "Exit code: $exitCode", $defragOutput) |
                Set-Content -LiteralPath $candidate -Encoding UTF8
            $logPath = $candidate
        } catch {
            $maintenanceStatus = "Failed: $($_.Exception.Message)"
        }
    }
    [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        IPv4Addresses = @(Get-NetIPAddress -AddressFamily IPv4 |
            Select-Object -ExpandProperty IPAddress)
        OSCaption = $os.Caption
        OSVersion = $os.Version
        OSBuild = $os.BuildNumber
        RdpConfiguredEnabled = ($rdp.fDenyTSConnections -eq 0)
        RdpTcpListeners = $listeners
        FirewallProfiles = $profiles
        RdpAndExplicit3389Rules = $rules
        MaintenanceStatus = $maintenanceStatus
        DefragExitCode = $exitCode
        DefragLogPath = $logPath
        DefragOutput = $defragOutput
    }
}

$results = foreach ($ip in $targets) {
    Write-Host "`nAuditing $ip" -ForegroundColor Cyan
    $portProfile = @(foreach ($port in $ports) {
        [pscustomobject]@{ Port = $port; TCPStatus = (Test-LabTcp -TargetIP $ip -Port $port) }
    })
    $row = [ordered]@{
        TargetIP = $ip
        Timestamp = (Get-Date -Format o)
        EndpointType = 'Windows'
        PortProfile = $portProfile
        AccessStatus = 'Not attempted'
        EndpointEvidence = $null
        MaintenanceStatus = 'Not completed'
        Error = $null
    }

    try {
        if ($ip -in $LinuxTargets) {
            $row.EndpointType = 'Linux'
            $row.MaintenanceStatus = 'N/A - Windows C: defrag is not applicable; instructor approval required'
            if (-not (Get-Command ssh.exe -ErrorAction SilentlyContinue)) { throw 'Windows OpenSSH Client unavailable.' }
            $sshUser = Read-Host "Linux username for $ip (verify SSH host key first)"
            if ($sshUser -notmatch '^[A-Za-z_][A-Za-z0-9_.-]*$') { throw 'Invalid Linux username.' }
            # Read-only OS, listener and firewall audit. No Linux maintenance is forced.
            $command = 'echo HOSTNAME; hostname; echo IP_ADDRESSES; ip -4 addr show; echo OS_RELEASE; cat /etc/os-release; echo KERNEL_BUILD; uname -a; echo TCP_LISTENERS; ss -lnt; echo FIREWALL; if command -v ufw >/dev/null 2>&1; then sudo -n ufw status verbose || echo FIREWALL_PRIVILEGE_REQUIRED; elif command -v nft >/dev/null 2>&1; then sudo -n nft list ruleset || echo FIREWALL_PRIVILEGE_REQUIRED; elif command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --list-all || echo FIREWALL_QUERY_FAILED; else echo FIREWALL_TOOL_NOT_FOUND; fi'
            $sshOutput = (& ssh.exe -o ConnectTimeout=5 -o StrictHostKeyChecking=yes "$sshUser@$ip" $command | Out-String)
            if ($LASTEXITCODE -ne 0) { throw "SSH exited with code $LASTEXITCODE" }
            $row.AccessStatus = 'SSH connected; inspect evidence for incomplete checks'
            $row.EndpointEvidence = $sshOutput
        } else {
            if ($ip -in $localIPs) {
                $evidence = & $windowsAudit ([bool]$RunMaintenance) $runId
                $row.AccessStatus = 'Local Windows audit'
            } else {
                $cred = Get-Credential -Message "Authorized administrator credentials for lab endpoint $ip"
                if (-not $cred) { throw 'Credential prompt cancelled.' }
                $evidence = Invoke-Command -ComputerName $ip -Credential $cred -Authentication Negotiate -ScriptBlock $windowsAudit -ArgumentList ([bool]$RunMaintenance),$runId -ErrorAction Stop
                $row.AccessStatus = 'Authenticated WinRM audit'
            }
            $row.EndpointEvidence = $evidence
            $row.MaintenanceStatus = $evidence.MaintenanceStatus
            if ($ip -notin @($evidence.IPv4Addresses)) {
                $row.Error = 'Target IP was not present in endpoint-reported IPv4 addresses; verify identity.'
            }
        }
    } catch {
        $row.AccessStatus = 'Failed or incomplete'
        $row.Error = $_.Exception.Message
    }
    [pscustomobject]$row
}

$report = [pscustomobject]@{
    RunID = $runId
    AuditorComputer = $env:COMPUTERNAME
    AuditScope = 'Authorized IT-454L lab endpoints only'
    MaintenanceRequested = [bool]$RunMaintenance
    PortMeaning = 'TCP reachability from auditor only; not a full security verdict.'
    FirewallRuleScope = 'Built-in RemoteDesktop rules and explicit local port 3389 rules; not an exhaustive effective-policy calculation.'
    Results = @($results)
}
$jsonPath = Join-Path $reportDir 'Compliance-Audit.json'
$textPath = Join-Path $reportDir 'Compliance-Audit.txt'
$report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
$summary = $results | Select-Object TargetIP,EndpointType,AccessStatus,MaintenanceStatus,Error
$lines = @(
    "Audit run: $runId"
    "Auditor: $env:COMPUTERNAME"
    ($summary | Format-Table -AutoSize -Wrap | Out-String -Width 200)
)
foreach ($entry in $results) {
    $lines += "`n===== $($entry.TargetIP) ====="
    $lines += ($entry.PortProfile | Format-Table -AutoSize | Out-String)
    $lines += ($entry.EndpointEvidence | ConvertTo-Json -Depth 10)
    if ($entry.Error) { $lines += "Error: $($entry.Error)" }
}
$lines | Set-Content -LiteralPath $textPath -Encoding UTF8
$summary | Format-Table -AutoSize -Wrap
Write-Host "JSON report: $jsonPath" -ForegroundColor Green
Write-Host "Text report: $textPath" -ForegroundColor Green
Write-Host 'Peer sign-off remains manual; inspect reports, errors and endpoint logs before declaring PASS.'
