<#
.SYNOPSIS
    Scans a list of IP addresses from voip-phone-ips.txt (plus any interactively added IPs)
    to identify VoIP phones (Cisco Enterprise, Cisco 3PCC/MPP, Polycom, Snom) and extract device details.
.PARAMETER MPPAdminPass
    Optional admin password for Cisco 3PCC/MPP phones (used to authenticate via web form and extract Extension & Serial Number).
.EXAMPLE
    .\Find-VoIPPhones-Workgroup.ps1
    Loads IPs from voip-phone-ips.txt, prompts to add more, and scans without 3PCC admin login.
.EXAMPLE
    .\Find-VoIPPhones-Workgroup.ps1 -MPPAdminPass "My3PCCPassword"
    Loads IPs from voip-phone-ips.txt, prompts to add more, and authenticates into Cisco 3PCC/MPP phones.
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $false)]
    [string]$MPPAdminPass
)

$TimeoutMs = 500 # Fast TCP port check timeout in milliseconds

# Locate voip-phone-ips.txt in the same folder as the script (falls back to current directory if run interactively)
$ScriptDir  = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $PSScriptRoot } else { (Get-Location).Path }
$IpFilePath = Join-Path -Path $ScriptDir -ChildPath "voip-phone-ips.txt"

# Ignore self-signed SSL certificate errors for HTTPS probes (PowerShell 5.1 compatible)
if (-not ([System.Management.Automation.PSTypeName]'TrustAllCertsPolicy').Type) {
    Add-Type @"
    using System.Net;
    using System.Security.Cryptography.X509Certificates;
    public class TrustAllCertsPolicy : ICertificatePolicy {
        public bool CheckValidationResult(ServicePoint srvPoint, X509Certificate certificate, WebRequest request, int certificateProblem) {
            return true;
        }
    }
"@
    [System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls

# ==============================================================================
# STEP 1: LOAD & INTERACTIVELY UPDATE IP LIST (voip-phone-ips.txt)
# ==============================================================================
$TargetIPs = New-Object System.Collections.Generic.List[string]

Write-Host "1. Checking for IP list file: $IpFilePath" -ForegroundColor Cyan
if (Test-Path -Path $IpFilePath) {
    $ExistingLines = Get-Content -Path $IpFilePath -ErrorAction SilentlyContinue
    foreach ($Line in $ExistingLines) {
        $CleanIP = $Line.Trim()
        # Skip empty lines and comments
        if ([string]::IsNullOrWhiteSpace($CleanIP) -or $CleanIP.StartsWith("#")) {
            continue
        }
        $ParsedIP = $null
        if ([System.Net.IPAddress]::TryParse($CleanIP, [ref]$ParsedIP)) {
            if (-not $TargetIPs.Contains($ParsedIP.IPAddressToString)) {
                $TargetIPs.Add($ParsedIP.IPAddressToString)
            }
        }
        else {
            Write-Warning "   Ignoring invalid IP entry in file: '$CleanIP'"
        }
    }
    Write-Host "   Loaded $($TargetIPs.Count) valid phone IP(s) from voip-phone-ips.txt." -ForegroundColor Green
}
else {
    New-Item -Path $IpFilePath -ItemType File -Force | Out-Null
    Write-Host "   File not found. Created new empty file: voip-phone-ips.txt" -ForegroundColor Yellow
}

Write-Host "`n2. Add additional phone IPs (type 'no' or leave blank and press Enter to start scan):" -ForegroundColor Cyan
while ($true) {
    $UserInput = Read-Host "   Enter phone IP address (or 'no' to continue)"
    $Trimmed   = if ($null -ne $UserInput) { $UserInput.Trim() } else { "" }

    if ([string]::IsNullOrWhiteSpace($Trimmed) -or $Trimmed -match '^(no|n)$') {
        break
    }

    $ValidatedIP = $null
    if ([System.Net.IPAddress]::TryParse($Trimmed, [ref]$ValidatedIP) -and $ValidatedIP.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $NormalizedIP = $ValidatedIP.IPAddressToString
        if ($TargetIPs.Contains($NormalizedIP)) {
            Write-Host "      -> $NormalizedIP is already in the list." -ForegroundColor Yellow
        }
        else {
            $TargetIPs.Add($NormalizedIP)
            Add-Content -Path $IpFilePath -Value $NormalizedIP -Encoding UTF8
            Write-Host "      -> Added $NormalizedIP to voip-phone-ips.txt." -ForegroundColor Green
        }
    }
    else {
        Write-Warning "      Invalid IPv4 address '$Trimmed'. Please enter a valid IPv4 address (e.g., 192.168.1.50) or 'no'."
    }
}

if ($TargetIPs.Count -eq 0) {
    Write-Warning "`nNo phone IPs provided in voip-phone-ips.txt or entered interactively. Exiting."
    exit
}

# ==============================================================================
# HELPER FUNCTIONS FOR PORT, HTTP, SIP, AND 3PCC AUTHENTICATED EXTRACTION
# ==============================================================================
function Test-TcpPort {
    param ([string]$IP, [int]$Port, [int]$Timeout = 500)
    $TcpClient = New-Object System.Net.Sockets.TcpClient
    try {
        $Connect = $TcpClient.BeginConnect($IP, $Port, $null, $null)
        $Wait = $Connect.AsyncWaitHandle.WaitOne($Timeout, $false)
        if ($Wait -and $TcpClient.Connected) {
            $TcpClient.EndConnect($Connect)
            return $true
        }
        return $false
    }
    catch { return $false }
    finally { $TcpClient.Close(); $TcpClient.Dispose() }
}

function Get-Cisco3PCCEncValue {
    param (
        [string]$Role,
        [string]$Data,
        [string]$Nonce
    )

    $Buffer1 = $Data
    $Length2 = $Data.Length
    if ($Length2 -lt 10) {
        $Buffer1 += "0$Length2"
    }
    else {
        $Buffer1 += "$Length2"
    }
    $Length2 = $Length2 + 2

    $Sb = New-Object System.Text.StringBuilder
    [void]$Sb.Append($Role)

    for ($p = 0; $p -lt 127; $p++) {
        $TempCount = $p % $Length2
        [void]$Sb.Append($Buffer1.Substring($TempCount, 1))
    }
    [void]$Sb.Append($Nonce)

    $Sha256 = [System.Security.Cryptography.SHA256]::Create()
    $Bytes  = [System.Text.Encoding]::UTF8.GetBytes($Sb.ToString())
    $Hash   = $Sha256.ComputeHash($Bytes)
    $Sha256.Dispose()

    return ([System.BitConverter]::ToString($Hash) -replace '-', '').ToLower()
}

function Get-Cisco3PCCAuthenticatedDetails {
    param (
        [string]$IP,
        [bool]$HasHttps,
        [string]$AdminPassword
    )

    $Details = [PSCustomObject]@{
        Success         = $false
        ModelNumber     = $null
        Extension       = "N/A"
        FirmwareVersion = $null
        SerialNumber    = "N/A"
    }

    if ([string]::IsNullOrWhiteSpace($AdminPassword)) {
        return $Details
    }

    $BaseUrl = if ($HasHttps) { "https://$IP" } else { "http://$IP" }
    $Session = $null
    $StatusContent = $null
    $CfgContent    = $null

    try {
        # 1. Load login page to check whether this firmware uses 12.x CSRFToken + SHA-256 or 11.x plain login
        $LoginGet = Invoke-WebRequest -Uri "$BaseUrl/admin/login.cgi" -SessionVariable Session -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop

        if ($LoginGet.Content -match 'name=["'']CSRFToken["'']\s+value=["'']([^"'']+)["'']') {
            # --- 12.x Firmware (CSRFToken + SHA-256 enc_value) ---
            $CsrfToken = $Matches[1]
            $HashedPwd = Get-Cisco3PCCEncValue -Role "admin" -Data $AdminPassword -Nonce $CsrfToken
            $PostBody = @{
                userName  = "admin"
                userPwd   = $HashedPwd
                CSRFToken = $CsrfToken
            }
            $null = Invoke-WebRequest -Uri "$BaseUrl/admin/login.cgi" -Method Post -Body $PostBody -WebSession $Session -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
        }
        else {
            # --- 11.2.x Firmware (Plain form POST without CSRFToken) ---
            $PostBody = @{
                userName = "admin"
                userPwd  = $AdminPassword
                user     = "admin"
                pwd      = $AdminPassword
            }
            $null = Invoke-WebRequest -Uri "$BaseUrl/admin/login.cgi" -Method Post -Body $PostBody -WebSession $Session -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
        }

        $StatusResp = Invoke-WebRequest -Uri "$BaseUrl/admin/status.xml" -WebSession $Session -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
        if ($StatusResp.Content -notmatch "loginpage") {
            $StatusContent = $StatusResp.Content
            try {
                $CfgContent = (Invoke-WebRequest -Uri "$BaseUrl/admin/spacfg.xml" -WebSession $Session -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop).Content
            }
            catch {}
        }
    }
    catch {
        # Fallback: Try HTTP Basic / Digest auth directly on /admin/status.xml (common on older 11.x MPP builds)
        try {
            $SecPass = ConvertTo-SecureString $AdminPassword -AsPlainText -Force
            $Creds   = New-Object System.Management.Automation.PSCredential("admin", $SecPass)
            $StatusResp = Invoke-WebRequest -Uri "$BaseUrl/admin/status.xml" -Credential $Creds -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
            if ($StatusResp.Content -notmatch "loginpage") {
                $StatusContent = $StatusResp.Content
                try {
                    $CfgContent = (Invoke-WebRequest -Uri "$BaseUrl/admin/spacfg.xml" -Credential $Creds -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop).Content
                }
                catch {}
            }
        }
        catch {}
    }

    # Parse extracted XML content if any auth method succeeded
    if (-not [string]::IsNullOrWhiteSpace($StatusContent)) {
        $Details.Success = $true
        if ($StatusContent -match "<Serial_Number>([^<]+)</Serial_Number>") {
            $Details.SerialNumber = $Matches[1].Trim()
        }
        if ($StatusContent -match "<Product_Name>([^<]+)</Product_Name>") {
            $Details.ModelNumber = $Matches[1].Trim()
        }
        if ($StatusContent -match "<Software_Version>([^<]+)</Software_Version>") {
            $Details.FirmwareVersion = $Matches[1].Trim()
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($CfgContent)) {
        if ($CfgContent -match "<User_ID_1_[^>]*>([^<]+)</User_ID_1_>") {
            $Details.Extension = $Matches[1].Trim()
        }
    }

    return $Details
}

function Get-SipOptionsInfo {
    param ([string]$IP, [int]$Timeout = 1500)

    $UdpClient = New-Object System.Net.Sockets.UdpClient
    $UdpClient.Client.ReceiveTimeout = $Timeout

    try {
        $UdpClient.Connect($IP, 5060)
        $LocalEP = $UdpClient.Client.LocalEndPoint
        $LocalIP = $LocalEP.Address.IPAddressToString
        $LocalPort = $LocalEP.Port
        $Branch = "z9hG4bK-" + [guid]::NewGuid().ToString("N").Substring(0, 12)
        $CallID = [guid]::NewGuid().ToString("N")

        $SipOptions = @(
            "OPTIONS sip:$IP SIP/2.0"
            "Via: SIP/2.0/UDP ${LocalIP}:${LocalPort};branch=$Branch;rport"
            "From: <sip:scanner@$LocalIP>;tag=12345"
            "To: <sip:$IP>"
            "Call-ID: $CallID@$LocalIP"
            "CSeq: 1 OPTIONS"
            "Contact: <sip:scanner@${LocalIP}:${LocalPort}>"
            "Max-Forwards: 70"
            "User-Agent: PowerShell-VoIP-Scanner"
            "Accept: application/sdp"
            "Content-Length: 0"
            ""
            ""
        ) -join "`r`n"

        $Bytes = [System.Text.Encoding]::ASCII.GetBytes($SipOptions)
        [void]$UdpClient.Send($Bytes, $Bytes.Length)

        $RemoteEP = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $ResponseBytes = $UdpClient.Receive([ref]$RemoteEP)
        $ResponseText = [System.Text.Encoding]::ASCII.GetString($ResponseBytes)

        # Parse either Server: or User-Agent: header
        if ($ResponseText -match "(?m)^(?:Server|User-Agent):\s*(.+)$") {
            $AgentHeader = $Matches[1].Trim()

            if ($AgentHeader -match "^Cisco-(CP-[A-Za-z0-9-]+)/(.*)$") {
                return [PSCustomObject]@{
                    Success         = $true
                    Vendor          = "Cisco"
                    ModelNumber     = $Matches[1]
                    FirmwareVersion = $Matches[2].Trim()
                    RawHeader       = $AgentHeader
                }
            }
            elseif ($AgentHeader -match "^Cisco/(SPA[A-Za-z0-9]+)-(.*)$") {
                return [PSCustomObject]@{
                    Success         = $true
                    Vendor          = "Cisco"
                    ModelNumber     = $Matches[1]
                    FirmwareVersion = $Matches[2].Trim()
                    RawHeader       = $AgentHeader
                }
            }
            elseif ($AgentHeader -match "Polycom[A-Za-z0-9_-]*-([A-Za-z0-9_]+)-UA/([0-9.*-]+)") {
                return [PSCustomObject]@{
                    Success         = $true
                    Vendor          = "Polycom"
                    ModelNumber     = $Matches[1]
                    FirmwareVersion = $Matches[2].Trim()
                    RawHeader       = $AgentHeader
                }
            }
            elseif ($AgentHeader -match "(snom[0-9A-Za-z-]+)[/\s-]+([0-9.*-]+)") {
                return [PSCustomObject]@{
                    Success         = $true
                    Vendor          = "Snom"
                    ModelNumber     = $Matches[1]
                    FirmwareVersion = $Matches[2].Trim()
                    RawHeader       = $AgentHeader
                }
            }
            elseif ($AgentHeader -match "Grandstream\s+([A-Za-z0-9_-]+)\s+([0-9.*-]+)") {
                return [PSCustomObject]@{
                    Success         = $true
                    Vendor          = "Grandstream"
                    ModelNumber     = $Matches.Item(1)
                    FirmwareVersion = $Matches.Item(2).Trim()
                    RawHeader       = $AgentHeader
                }
            }
            else {
                return [PSCustomObject]@{
                    Success         = $true
                    Vendor          = "Unknown"
                    ModelNumber     = $AgentHeader
                    FirmwareVersion = "Unknown"
                    RawHeader       = $AgentHeader
                }
            }
        }
    }
    catch {
        # Timeout or ICMP unreachable
    }
    finally {
        $UdpClient.Close()
        $UdpClient.Dispose()
    }

    return [PSCustomObject]@{ Success = $false }
}

function Get-CiscoPhoneDetails {
    param (
        [string]$IP,
        [bool]$HasHttp,
        [bool]$HasHttps,
        [string]$MPPPassword
    )

    $Result = [PSCustomObject]@{
        IsPhone         = $false
        HostName        = "N/A"
        FirmwareType    = "Unknown"
        ModelNumber     = "Unknown"
        Extension       = "N/A"
        FirmwareVersion = "N/A"
        SerialNumber    = "N/A"
    }

    # 1. Probe HTTP GET / first (Read-only GET)
    if ($HasHttp) {
        try {
            $Response = Invoke-WebRequest -Uri "http://$IP/" -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
            $Html = $Response.Content

            # A. Cisco Enterprise Phone (Unauthenticated web status page)
            if ($Html -match "(SEP[0-9A-Fa-f]{12})" -or $Html -match "CP-\d{4}[A-Za-z0-9-]*") {
                $Result.IsPhone      = $true
                $Result.FirmwareType = "Cisco Enterprise"

                if ($Html -match "(SEP[0-9A-Fa-f]{12})") {
                    $Result.HostName = $Matches[1].ToUpper()
                }

                if ($Html -match "(CP-\d{4}[A-Za-z0-9-]*)") {
                    $Result.ModelNumber = $Matches[1]
                }

                # Try XML endpoint for clean HostName, Model, Serial, Firmware Version, and Phone DN (Extension)
                try {
                    [xml]$XmlInfo = (Invoke-WebRequest -Uri "http://$IP/DeviceInformationX" -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop).Content
                    if ($XmlInfo.DeviceInformation.HostName) {
                        $Result.HostName = $XmlInfo.DeviceInformation.HostName.Trim().ToUpper()
                    }
                    if ($XmlInfo.DeviceInformation.modelNumber) {
                        $Result.ModelNumber = $XmlInfo.DeviceInformation.modelNumber.Trim()
                    }
                    if ($XmlInfo.DeviceInformation.serialNumber) {
                        $Result.SerialNumber = $XmlInfo.DeviceInformation.serialNumber.Trim()
                    }
                    if ($XmlInfo.DeviceInformation.versionID -and $XmlInfo.DeviceInformation.versionID -notmatch "(?:=|^\s*V\d+\b)") {
                        $Result.FirmwareVersion = $XmlInfo.DeviceInformation.versionID.Trim()
                    }
                    if ($XmlInfo.DeviceInformation.phoneDN) {
                        $Result.Extension = $XmlInfo.DeviceInformation.phoneDN.Trim()
                    }
                }
                catch {
                    # Ignore if /DeviceInformationX is unavailable on older models (e.g., CP-6941, CP-8941)
                }

                # Fallback HTML scraping for CP-6900 / CP-7800 / CP-8900 series
                if ($Result.SerialNumber -eq "N/A" -and $Html -match "(?is)Serial Number\s*</[^>]+>\s*(?:<[^>]+>\s*)*([^<\s][^<]*?)\s*<") {
                    $Result.SerialNumber = $Matches[1].Trim()
                }

                if ($Result.FirmwareVersion -eq "N/A") {
                    if ($Html -match "(?is)(?:App Load ID|Active Load ID)(?:\s*<[^>]+>\s*)+([^<\s][^<]*?)\s*<") {
                        $Result.FirmwareVersion = $Matches[1].Trim().Trim('*')
                    }
                    elseif ($Html -match "(?is)>\s*Version\s*(?:<[^>]+>\s*)+(?!V\d+\b)([^<\s][^<]*?)\s*<") {
                        $Result.FirmwareVersion = $Matches[1].Trim().Trim('*')
                    }
                }
                else {
                    $Result.FirmwareVersion = $Result.FirmwareVersion.Trim('*')
                }

                if ($Result.Extension -eq "N/A" -and $Html -match "(?is)Phone DN(?:\s+\d+)?\s*</[^>]+>\s*(?:<[^>]+>\s*)*([0-9+*#A-Za-z-]+)") {
                    $Result.Extension = $Matches[1].Trim()
                }

                return $Result
            }
            # B. Polycom Web Configuration Utility
            elseif ($Html -match "Polycom|SoundPoint|VVX|CCX") {
                $Result.IsPhone      = $true
                $Result.FirmwareType = "Polycom"
            }
            # C. Snom Web Interface (Never attempt login POST to avoid 3-strike lockout)
            elseif ($Html -match "snom") {
                $Result.IsPhone      = $true
                $Result.FirmwareType = "Snom"
                if ($Html -match "(snom[0-9A-Za-z-]+)") {
                    $Result.ModelNumber = $Matches[1]
                }
            }
            # D. Cisco 3PCC / MPP Web Interface
            elseif ($Html -match "3pccTitle|Multiplatform|3PCC|loginpage" -or $Html -match 'type=["'']password["'']') {
                $Result.IsPhone      = $true
                $Result.FirmwareType = "Cisco 3PCC / MPP"
            }
        }
        catch {
            $WwwAuth = if ($_.Exception.Response) { $_.Exception.Response.Headers["WWW-Authenticate"] } else { $null }
            $StatusCode = if ($_.Exception.Response) { $_.Exception.Response.StatusCode.value__ } else { 0 }

            if ($WwwAuth -match "snom") {
                $Result.IsPhone      = $true
                $Result.FirmwareType = "Snom"
                if ($WwwAuth -match "(snom[0-9A-Za-z-]+)") {
                    $Result.ModelNumber = $Matches
                }
            }
            elseif ($WwwAuth -match "Polycom") {
                $Result.IsPhone      = $true
                $Result.FirmwareType = "Polycom"
            }
            elseif ($StatusCode -in @(401, 403)) {
                $Result.IsPhone      = $true
                $Result.FirmwareType = "Cisco 3PCC / MPP"
            }
        }
    }

    # 2. Check HTTPS if HTTP was closed or didn't already confirm the device type
    if ($HasHttps -and $Result.FirmwareType -eq "Unknown") {
        try {
            $HttpsResponse = Invoke-WebRequest -Uri "https://$IP/" -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
            $HttpsHtml = $HttpsResponse.Content

            if ($HttpsHtml -match "Polycom|SoundPoint|VVX|CCX") {
                $Result.IsPhone      = $true
                $Result.FirmwareType = "Polycom"
            }
            elseif ($HttpsHtml -match "snom") {
                $Result.IsPhone      = $true
                $Result.FirmwareType = "Snom"
                if ($HttpsHtml -match "(snom[0-9A-Za-z-]+)") {
                    $Result.ModelNumber = $Matches
                }
            }
            elseif ($HttpsHtml -match '3pccTitle|Multiplatform|3PCC|loginpage|Cisco|type=["'']password["'']') {
                $Result.IsPhone      = $true
                $Result.FirmwareType = "Cisco 3PCC / MPP"
            }
        }
        catch {
            $WwwAuth = if ($_.Exception.Response) { $_.Exception.Response.Headers["WWW-Authenticate"] } else { $null }
            $StatusCode = if ($_.Exception.Response) { $_.Exception.Response.StatusCode.value__ } else { 0 }

            if ($WwwAuth -match "snom") {
                $Result.IsPhone      = $true
                $Result.FirmwareType = "Snom"
                if ($WwwAuth -match "(snom[0-9A-Za-z-]+)") {
                    $Result.ModelNumber = $Matches
                }
            }
            elseif ($WwwAuth -match "Polycom") {
                $Result.IsPhone      = $true
                $Result.FirmwareType = "Polycom"
            }
            elseif ($StatusCode -in @(401, 403)) {
                $Result.IsPhone      = $true
                $Result.FirmwareType = "Cisco 3PCC / MPP"
            }
        }
    }

    # 3. Query UDP 5060 SIP OPTIONS for model/firmware details (safe read-only SIP probe for all non-Enterprise phones)
    if ($Result.FirmwareType -ne "Cisco Enterprise") {
        $SipInfo = Get-SipOptionsInfo -IP $IP -Timeout 1000
        if ($SipInfo.Success) {
            $Result.IsPhone = $true
            if ($SipInfo.ModelNumber -and $SipInfo.ModelNumber -ne "Unknown") {
                $Result.ModelNumber = $SipInfo.ModelNumber
            }
            if ($SipInfo.FirmwareVersion -and $SipInfo.FirmwareVersion -ne "Unknown") {
                $Result.FirmwareVersion = $SipInfo.FirmwareVersion
            }

            if ($Result.FirmwareType -eq "Unknown") {
                if ($SipInfo.Vendor -eq "Polycom") {
                    $Result.FirmwareType = "Polycom"
                }
                elseif ($SipInfo.Vendor -eq "Snom") {
                    $Result.FirmwareType = "Snom"
                }
                elseif ($SipInfo.Vendor -eq "Grandstream") {
                    $Result.FirmwareType = "Grandstream"
                }
                elseif ($SipInfo.RawHeader -match "3PCC|SPA") {
                    $Result.FirmwareType = "Cisco 3PCC / MPP"
                }
                else {
                    $Result.FirmwareType = "Cisco SIP Device"
                }
            }
        }
    }

    # 4. ONLY if confirmed Cisco 3PCC/MPP (never Snom or Polycom!), log in to extract Extension, Serial, and Full FW
    if ($Result.FirmwareType -eq "Cisco 3PCC / MPP" -and ($HasHttp -or $HasHttps) -and -not [string]::IsNullOrWhiteSpace($MPPPassword)) {
        $AuthDetails = Get-Cisco3PCCAuthenticatedDetails -IP $IP -HasHttps $HasHttps -AdminPassword $MPPPassword
        if ($AuthDetails.Success) {
            if ($AuthDetails.ModelNumber)     { $Result.ModelNumber     = $AuthDetails.ModelNumber }
            if ($AuthDetails.FirmwareVersion) { $Result.FirmwareVersion = $AuthDetails.FirmwareVersion }
            if ($AuthDetails.SerialNumber)    { $Result.SerialNumber    = $AuthDetails.SerialNumber }
            if ($AuthDetails.Extension)       { $Result.Extension       = $AuthDetails.Extension }
        }
    }

    return $Result
}

# ==============================================================================
# STEP 3: SCAN ALL TARGET IPS FOR VOIP PHONES
# ==============================================================================
Write-Host "`n3. Scanning $($TargetIPs.Count) Target IP(s) for VoIP Phones..." -ForegroundColor Cyan
$DiscoveredPhones = @()

foreach ($IP in $TargetIPs) {
    $HasHttp  = Test-TcpPort -IP $IP -Port 80 -Timeout $TimeoutMs
    $HasHttps = Test-TcpPort -IP $IP -Port 443 -Timeout $TimeoutMs

    # Probe HTTP/HTTPS, SIP OPTIONS, and authenticated 3PCC XML
    $PhoneInfo = Get-CiscoPhoneDetails -IP $IP -HasHttp $HasHttp -HasHttps $HasHttps -MPPPassword $MPPAdminPass

    if ($PhoneInfo.IsPhone) {
        $Protocol = @()
        if ($HasHttp)  { $Protocol += "HTTP (80)" }
        if ($HasHttps) { $Protocol += "HTTPS (443)" }
        if ($Protocol.Count -eq 0) { $Protocol += "SIP Only (5060)" }
        $ProtoString = $Protocol -join ", "

        Write-Host "   [FOUND] $IP | $($PhoneInfo.HostName) | $($PhoneInfo.FirmwareType) | Model: $($PhoneInfo.ModelNumber) | Ext: $($PhoneInfo.Extension) | SN: $($PhoneInfo.SerialNumber)" -ForegroundColor Green

        $DiscoveredPhones += [PSCustomObject]@{
            IPAddress       = $IP
            HostName        = $PhoneInfo.HostName
            FirmwareType    = $PhoneInfo.FirmwareType
            ModelNumber     = $PhoneInfo.ModelNumber
            Extension       = $PhoneInfo.Extension
            FirmwareVersion = $PhoneInfo.FirmwareVersion
            SerialNumber    = $PhoneInfo.SerialNumber
            WebServices     = $ProtoString
        }
    }
    else {
        Write-Host "   [SKIP]  $IP | No VoIP phone detected" -ForegroundColor DarkGray
    }
}

Write-Host "`n--- Scan Complete ---" -ForegroundColor Cyan
Write-Host "Total Phones Found: $($DiscoveredPhones.Count)" -ForegroundColor Green

# ==============================================================================
# STEP 4: CONSOLE TEXT OUTPUT
# ==============================================================================
if ($DiscoveredPhones.Count -eq 0) {
    Write-Warning "No VoIP phones were discovered during this scan."
    exit
}

$DiscoveredPhones | Format-Table -AutoSize

