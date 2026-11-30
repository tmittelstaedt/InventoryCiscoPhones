<#
.SYNOPSIS
    Connects via SSH to a FreePBX / Asterisk server, queries both chan_pjsip and chan_sip
    for registered VoIP phones, filters out SIP trunks and unregistered peers, and writes
    unique phone IP addresses to voip-phone-ips.txt.
.PARAMETER AsteriskHost
    Hostname or IP address of the FreePBX / Asterisk server (e.g., phony.pdnit.com).
.PARAMETER SshUser
    SSH username on the Asterisk server (e.g., tedm).
.PARAMETER ExcludeIPs
    Optional array of IPv4 addresses (such as upstream PBX/trunk gateways) to exclude.
.PARAMETER Append
    If specified, merges newly discovered IPs into an existing voip-phone-ips.txt instead of overwriting it.
.EXAMPLE
    .\Get-AsteriskPhoneIPs.ps1 -AsteriskHost "phony.pdnit.com" -SshUser "tedm"
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $true)]
    [string]$AsteriskHost,

    [Parameter(Mandatory = $true)]
    [string]$SshUser,

    [Parameter(Mandatory = $false)]
    [string[]]$ExcludeIPs = @(),

    [Parameter(Mandatory = $false)]
    [switch]$Append
)

if (-not (Get-Command "ssh.exe" -ErrorAction SilentlyContinue)) {
    Write-Error "Built-in OpenSSH client (ssh.exe) was not found."
    exit 1
}

$ScriptDir  = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $PSScriptRoot } else { (Get-Location).Path }
$IpFilePath = Join-Path -Path $ScriptDir -ChildPath "voip-phone-ips.txt"

$DiscoveredIPs = New-Object System.Collections.Generic.List[string]

if ($Append -and (Test-Path -Path $IpFilePath)) {
    foreach ($Line in (Get-Content -Path $IpFilePath -ErrorAction SilentlyContinue)) {
        $Clean = $Line.Trim()
        if ([string]::IsNullOrWhiteSpace($Clean) -or $Clean.StartsWith("#")) { continue }
        $Parsed = $null
        if ([System.Net.IPAddress]::TryParse($Clean, [ref]$Parsed)) {
            if (-not $DiscoveredIPs.Contains($Parsed.IPAddressToString)) {
                $DiscoveredIPs.Add($Parsed.IPAddressToString)
            }
        }
    }
    Write-Host "Loaded $($DiscoveredIPs.Count) existing IP(s) from voip-phone-ips.txt (-Append mode)." -ForegroundColor Cyan
}

# ==============================================================================
# STEP 1: QUERY ASTERISK VIA SSH (chan_pjsip & chan_sip)
# ==============================================================================
Write-Host "1. Connecting to $SshUser@$AsteriskHost via SSH..." -ForegroundColor Cyan
Write-Host "   (Enter your SSH password, then your 'su' root password when prompted)" -ForegroundColor Yellow

$RemoteScript = @'
echo "===AST-BEGIN==="
su -c '/usr/sbin/asterisk -rx "pjsip show contacts"; echo "---SECTION-SPLIT---"; /usr/sbin/asterisk -rx "sip show peers"'
echo "===AST-END==="
'@ -replace "`r", ""

$EncodedCmd = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($RemoteScript))
$RemoteOneLiner = 'echo ' + $EncodedCmd + ' | base64 -d > /tmp/ast_run.sh && sh /tmp/ast_run.sh; rm -f /tmp/ast_run.sh'

# Run ssh.exe natively in the foreground console so both SSH and 'su' TTY prompts work
& ssh.exe -tt "$SshUser@$AsteriskHost" $RemoteOneLiner

# Read the printed lines from the PowerShell console screen buffer
$RawUI      = $Host.UI.RawUI
$BufferSize = $RawUI.BufferSize
$CursorPos  = $RawUI.CursorPosition
$TopRow     = [Math]::Max(0, $CursorPos.Y - 150)
$Rect       = New-Object System.Management.Automation.Host.Rectangle 0, $TopRow, ($BufferSize.Width - 1), $CursorPos.Y
$Cells      = $RawUI.GetBufferContents($Rect)

$AllBufferLines = New-Object System.Collections.Generic.List[string]
$RowCount = $CursorPos.Y - $TopRow + 1
$ColCount = $BufferSize.Width

for ($r = 0; $r -lt $RowCount; $r++) {
    $Sb = New-Object System.Text.StringBuilder
    for ($c = 0; $c -lt $ColCount; $c++) {
        [void]$Sb.Append($Cells.GetValue($r, $c).Character)
    }
    $AllBufferLines.Add($Sb.ToString().TrimEnd())
}

$OutputLines = New-Object System.Collections.Generic.List[string]
$Capturing   = $false
foreach ($BufLine in $AllBufferLines) {
    if ($BufLine -match '===AST-BEGIN===') {
        $OutputLines.Clear()
        $Capturing = $true
        continue
    }
    if ($BufLine -match '===AST-END===') {
        $Capturing = $false
        continue
    }
    if ($Capturing) {
        $OutputLines.Add($BufLine)
    }
}

$InSipSection = $false
$PjsipLines   = New-Object System.Collections.Generic.List[string]
$ChanSipLines = New-Object System.Collections.Generic.List[string]

foreach ($Line in $OutputLines) {
    if ($Line -match '---SECTION-SPLIT---') {
        $InSipSection = $true
        continue
    }
    if (-not $InSipSection) {
        $PjsipLines.Add($Line)
    }
    else {
        $ChanSipLines.Add($Line)
    }
}

# ==============================================================================
# STEP 2: PARSE chan_pjsip CONTACTS (FILTERING OUT SIP TRUNKS)
# ==============================================================================
Write-Host "`n2. Parsing chan_pjsip contacts..." -ForegroundColor Cyan
$PjsipCount = 0

foreach ($Line in $PjsipLines) {
    if ($Line -match 'Contact:\s*([^/\s]+)/sip:([^@\s]+)@([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\S*\s+[0-9a-fA-F]+\s+(\S+)') {
        $AorName = $Matches.Item(1).Trim()
        $SipUser = $Matches.Item(2).Trim()
        $RawIP   = $Matches.Item(3).Trim()
        $Status  = $Matches.Item(4).Trim()

        # Skip FreePBX trunk contacts (e.g. AOR ending in 'P' or user 'freepbx')
        if ($AorName -match '[A-Za-z]$' -or $SipUser -eq 'freepbx') {
            Write-Host "   [TRUNK] Skipping PJSIP trunk contact: $AorName ($RawIP)" -ForegroundColor DarkGray
            continue
        }

        if ($Status -ne 'Avail') {
            Write-Host "   [OFFLINE] Skipping unavailable PJSIP contact: $AorName ($RawIP - $Status)" -ForegroundColor DarkGray
            continue
        }

        $ParsedIP = $null
        if ([System.Net.IPAddress]::TryParse($RawIP, [ref]$ParsedIP)) {
            $NormIP = $ParsedIP.IPAddressToString
            if ($NormIP -eq '127.0.0.1' -or $ExcludeIPs -contains $NormIP) { continue }

            $PjsipCount++
            if (-not $DiscoveredIPs.Contains($NormIP)) {
                $DiscoveredIPs.Add($NormIP)
                Write-Host "   [PJSIP] Ext $AorName -> $NormIP" -ForegroundColor Green
            }
            else {
                Write-Host "   [PJSIP] Ext $AorName -> $NormIP (duplicate IP, already recorded)" -ForegroundColor DarkGreen
            }
        }
    }
}

# ==============================================================================
# STEP 3: PARSE chan_sip PEERS (FILTERING OUT UNREGISTERED / TRUNK PEERS)
# ==============================================================================
Write-Host "`n3. Parsing chan_sip peers..." -ForegroundColor Cyan
$ChanSipCount = 0

foreach ($Line in $ChanSipLines) {
    if ($Line -match '^\s*([^\s/]+)(?:/[^\s]+)?\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+.*?\bOK\b') {
        $PeerName = $Matches.Item(1).Trim()
        $RawIP    = $Matches.Item(2).Trim()

        # Skip non-numeric trunk peer names if present
        if ($PeerName -notmatch '^\d+$') {
            Write-Host "   [TRUNK] Skipping chan_sip trunk peer: $PeerName ($RawIP)" -ForegroundColor DarkGray
            continue
        }

        $ParsedIP = $null
        if ([System.Net.IPAddress]::TryParse($RawIP, [ref]$ParsedIP)) {
            $NormIP = $ParsedIP.IPAddressToString
            if ($NormIP -eq '127.0.0.1' -or $ExcludeIPs -contains $NormIP) { continue }

            $ChanSipCount++
            if (-not $DiscoveredIPs.Contains($NormIP)) {
                $DiscoveredIPs.Add($NormIP)
                Write-Host "   [SIP]   Ext $PeerName -> $NormIP" -ForegroundColor Green
            }
            else {
                Write-Host "   [SIP]   Ext $PeerName -> $NormIP (duplicate IP, already recorded)" -ForegroundColor DarkGreen
            }
        }
    }
}

# ==============================================================================
# STEP 4: WRITE voip-phone-ips.txt
# ==============================================================================
if ($DiscoveredIPs.Count -eq 0) {
    Write-Warning "`nNo active VoIP phone IPs were retrieved from $AsteriskHost. Check SSH/su authentication and try again."
    exit 1
}

$DiscoveredIPs | Set-Content -Path $IpFilePath -Encoding UTF8

Write-Host "`n--- Asterisk IP Extraction Complete ---" -ForegroundColor Cyan
Write-Host "Active PJSIP endpoints matched : $PjsipCount" -ForegroundColor Gray
Write-Host "Active chan_sip peers matched  : $ChanSipCount" -ForegroundColor Gray
Write-Host "Unique phone IPs written       : $($DiscoveredIPs.Count)" -ForegroundColor Green
Write-Host "Output file                    : $IpFilePath" -ForegroundColor Yellow
