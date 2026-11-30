\# VoIP Phone Discovery Toolkit (PowerShell 5.1)



A lightweight, two-script PowerShell 5.1 toolkit for \*\*Windows 11 Pro\*\* workgroup or domain environments that automatically harvests active VoIP phone IP addresses from a \*\*FreePBX / Asterisk\*\* server and inventories each endpoint across \*\*Cisco Enterprise\*\*, \*\*Cisco 3PCC / MPP\*\*, \*\*Polycom\*\*, \*\*Grandstream\*\*, and \*\*Snom\*\* hardware—without requiring Active Directory, RSAT, DHCP server modules, or third-party PowerShell SSH modules.



\## Scripts Included



1\. \*\*`Get-AsteriskPhoneIPs.ps1`\*\* — Connects via Windows built-in OpenSSH (`ssh.exe`) to a FreePBX / Asterisk Debian host, elevates via `su`, queries both `chan\_pjsip` (`pjsip show contacts`) and `chan\_sip` (`sip show peers`), filters out SIP trunks and offline/duplicate registrations, and writes unique IPv4 addresses to the `voip-phone-ips.txt` file on the Windows system.

2\. \*\*`Find-VoIPPhones-Workgroup.ps1`\*\* — Reads `voip-phone-ips.txt`, optionally lets you add extra IPs interactively (saving them back to the file), and probes every IP over HTTP (`80`), HTTPS (`443`), and UDP SIP `OPTIONS` (`5060`) to output an inventory table.



\---



\## Requirements



\* \*\*Operating System:\*\* Windows 11 Pro

\* \*\*PowerShell Version:\*\* Windows PowerShell 5.1

\* \*\*Windows Optional Feature:\*\* Built-in \*\*OpenSSH Client\*\* (`ssh.exe`, enabled by default on Windows 11)

\* \*\*External PowerShell Modules:\*\* None

\* \*\*Network Access:\*\*

&#x20; \* TCP `22` (SSH) to your FreePBX / Asterisk server (when using `Get-AsteriskPhoneIPs.ps1`)

&#x20; \* TCP `80` / `443` and/or UDP `5060` to target VoIP phones



\---



\## Supported Phone Families



| Platform / Vendor | Detection \& Data Extraction Method | Fields Retrieved |

| :--- | :--- | :--- |

| \*\*Cisco Enterprise (CUCM / CME)\*\*<br>\*(e.g., CP-6941, 7841, 7961G, 8845, 8941, 9971)\* | Unauthenticated HTTP status page \& `/DeviceInformationX` XML with HTML table fallback. | HostName (`SEP<MAC>`), Model, Extension (DN), Firmware Version, Serial Number |

| \*\*Cisco 3PCC / MPP\*\*<br>\*(e.g., CP-7841-3PCC, CP-8845-3PCC)\* | HTTP/HTTPS web UI fingerprint + authenticated login (11.x \& 12.x CSRF/SHA-256) when `-MPPAdminPass` is supplied. | Model, Extension, Firmware Version, Serial Number |

| \*\*Polycom\*\*<br>\*(e.g., SoundPoint IP, VVX series)\* | HTTPS/HTTP Web Configuration Utility fingerprint + UDP 5060 SIP `OPTIONS` header parsing. | Vendor, Model Number, Firmware Version |

| \*\*Grandstream\*\*<br>\*(e.g., HT801/802 ATAs, GXP/GRP series)\* | UDP 5060 SIP `OPTIONS` `Server` / `User-Agent` header parsing. | Vendor, Model Number, Firmware Version |

| \*\*Snom\*\*<br>\*(e.g., snom 360)\* | Read-only HTTP `WWW-Authenticate` / HTML check + SIP `OPTIONS` (skips web login attempts to prevent 3-strike lockout). | Vendor, Model Number (when advertised via SIP) |



\---



\## Usage



\### Step 1: Extract Active Phone IPs from FreePBX / Asterisk



```powershell

.\\Get-AsteriskPhoneIPs.ps1 -AsteriskHost "phony.example.com" -SshUser "adminuser"

```



\* Enter your SSH password, then your `su` root password when prompted.

\* Use `-Append` to merge new IPs into an existing `voip-phone-ips.txt` instead of overwriting it:

&#x20; ```powershell

&#x20; .\\Get-AsteriskPhoneIPs.ps1 -AsteriskHost "phony.example.com" -SshUser "adminuser" -Append

&#x20; ```

\* Use `-ExcludeIPs` to exclude specific internal gateway or trunk IPs:

&#x20; ```powershell

&#x20; .\\Get-AsteriskPhoneIPs.ps1 -AsteriskHost "phony.example.com" -SshUser "adminuser" -ExcludeIPs "172.16.1.6","172.16.1.10"

&#x20; ```



\### Step 2: Fingerprint \& Inventory Phones



Run with Cisco 3PCC/MPP authentication enabled:

```powershell

.\\Find-VoIPPhones-Workgroup.ps1 -MPPAdminPass "Your3PCCAdminPassword"

```



Or run read-only without 3PCC login:

```powershell

.\\Find-VoIPPhones-Workgroup.ps1

```



> \*\*Tip:\*\* You can also create or edit `voip-phone-ips.txt` manually with one IPv4 address per line. Blank lines and `#` comments are ignored.



\---



\## Example Output



```text

PS C:\\scripts> .\\Find-VoIPPhones-Workgroup.ps1 -MPPAdminPass "\*\*\*\*\*\*\*\*"

1\. Checking for IP list file: C:\\scripts\\voip-phone-ips.txt

&#x20;  Loaded 13 valid phone IP(s) from voip-phone-ips.txt.



2\. Add additional phone IPs (type 'no' or leave blank and press Enter to start scan):

&#x20;  Enter phone IP address (or 'no' to continue):



3\. Scanning 13 Target IP(s) for VoIP Phones...

&#x20;  \[FOUND] 172.16.1.200 | N/A | Polycom | Model: SPIP\_550 | Ext: N/A | SN: N/A

&#x20;  \[FOUND] 192.168.1.103 | N/A | Polycom | Model: VVX\_311 | Ext: N/A | SN: N/A

&#x20;  \[FOUND] 172.16.100.143 | N/A | Grandstream | Model: HT801 | Ext: N/A | SN: N/A

&#x20;  \[FOUND] 172.16.100.131 | N/A | Polycom | Model: VVX\_201 | Ext: N/A | SN: N/A

&#x20;  \[FOUND] 172.16.100.141 | N/A | Snom | Model: Unknown | Ext: N/A | SN: N/A

&#x20;  \[FOUND] 172.16.100.138 | N/A | Cisco 3PCC / MPP | Model: CP-8845-3PCC | Ext: 827 | SN: PUC22128NX8

&#x20;  \[FOUND] 192.168.1.162 | SEP00CCFC99AFFC | Cisco Enterprise | Model: CP-8845 | Ext: 793 | SN: PUC202500JG

&#x20;  \[FOUND] 192.168.1.174 | SEP00A3D1E795F1 | Cisco Enterprise | Model: CP-7841 | Ext: 794 | SN: WZP21170K3W

&#x20;  \[FOUND] 192.168.1.171 | SEP2C542D0F1112 | Cisco Enterprise | Model: CP-8941 | Ext: 795 | SN: PXN16240M4S

&#x20;  \[FOUND] 192.168.1.164 | SEP08CC68E91B71 | Cisco Enterprise | Model: CP-9971 | Ext: 807 | SN: FCH1714A4QP

&#x20;  \[FOUND] 172.16.100.112 | SEPAC7E8AB7258E | Cisco Enterprise | Model: CP-8845 | Ext: 822 | SN: PUC193801BK

&#x20;  \[FOUND] 172.16.100.223 | SEP001F6C81328D | Cisco Enterprise | Model: CP-7961G | Ext: 823 | SN: FCH120891YL

&#x20;  \[FOUND] 172.16.100.162 | SEP00270DC48A76 | Cisco Enterprise | Model: CP-6941 | Ext: 826 | SN: PXN140517Y9



\--- Scan Complete ---

Total Phones Found: 13



IPAddress      HostName        FirmwareType     ModelNumber  Extension FirmwareVersion                   SerialNumber WebServices

\---------      --------        ------------     -----------  --------- ---------------                   ------------ -----------

172.16.1.200   N/A             Polycom          SPIP\_550     N/A       4.0.15.1009                       N/A          HTTP (80), HTTPS (443)

192.168.1.103  N/A             Polycom          VVX\_311      N/A       6.4.7.4477                        N/A          HTTPS (443)

172.16.100.143 N/A             Grandstream      HT801        N/A       1.0.63.3                          N/A          HTTP (80)

172.16.100.131 N/A             Polycom          VVX\_201      N/A       6.4.7.4477                        N/A          HTTPS (443)

172.16.100.141 N/A             Snom             Unknown      N/A       N/A                               N/A          HTTP (80), HTTPS (443)

172.16.100.138 N/A             Cisco 3PCC / MPP CP-8845-3PCC 827       sip8845\_65.12-0-7MPP0201-66.loads PUC22128NX8  HTTP (80), HTTPS (443)

192.168.1.162  SEP00CCFC99AFFC Cisco Enterprise CP-8845      793       sip8845\_65.12-8-1-0101-482        PUC202500JG  HTTP (80), HTTPS (443)

192.168.1.174  SEP00A3D1E795F1 Cisco Enterprise CP-7841      794       sip78xx.12-8-1-0101-482           WZP21170K3W  HTTP (80), HTTPS (443)

192.168.1.171  SEP2C542D0F1112 Cisco Enterprise CP-8941      795       SIP 9-3-2SR1-2                    PXN16240M4S  HTTP (80)

192.168.1.164  SEP08CC68E91B71 Cisco Enterprise CP-9971      807       sip9971.9-4-2SR2-2                FCH1714A4QP  HTTP (80), HTTPS (443)

172.16.100.112 SEPAC7E8AB7258E Cisco Enterprise CP-8845      822       sip8845\_65.12-8-1-0101-482        PUC193801BK  HTTP (80), HTTPS (443)

172.16.100.223 SEP001F6C81328D Cisco Enterprise CP-7961G     823       SIP41.9-4-2SR3-1S                 FCH120891YL  HTTP (80), HTTPS (443)

172.16.100.162 SEP00270DC48A76 Cisco Enterprise CP-6941      826       SIP 9.4.1.3.SR3                   PXN140517Y9  HTTP (80)

```



