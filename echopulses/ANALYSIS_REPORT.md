# EchoPulses - Forensic Analysis Report

## Challenge Description
"An attacker gained access to a web server by exploiting a vulnerability. Analyze the provided artifacts to identify the commands the attacker executed and analyze the IOCs."

## Executive Summary
Analysis of the packet capture reveals a successful web application attack using an unrestricted file upload vulnerability to deploy an ASP.NET webshell. The attacker performed reconnaissance, domain enumeration, and deployed additional malware on the compromised server.

---

## Attack Timeline

### Phase 1: Initial Reconnaissance (Frames 7-371)
- **Frame 7-16**: Attacker browses application pages (Home.aspx, Login.aspx, Register.aspx)
- **Frame 330**: Registers user account via `/NotificationPortal/Register.aspx`
- **Frame 339-342**: Authenticates to application via `/NotificationPortal/Login.aspx`
- **Frame 344-368**: Navigates to Dashboard and Gallery pages

### Phase 2: Exploitation - File Upload (Frames 362-395)
- **Frame 362**: First upload - legitimate JPEG file `osos.jpg` (decoy/test)
- **Frame 395**: **CRITICAL** - Uploads webshell `401.aspx` via `/NotificationPortal/Send.aspx`
  - Exploits unrestricted file upload vulnerability
  - File uploaded to `/NotificationPortal/Uploads/401.aspx`

### Phase 3: Webshell Execution & Reconnaissance (Frames 408-527)
Commands executed through webshell (authenticated via XOR-encrypted parameters):

1. **Frame 408**: `whoami /all`
   - Identity: `COREAXIS\websvc`
   - Privileges: `BUILTIN\IIS_IUSRS`, High Mandatory Level
   - Key privileges: SeImpersonatePrivilege (Enabled)

2. **Frame 416-423**: Created flag markers
   - `echo flag{found_command1_ > flag1.txt`
   - `echo flag{found_command1_ > C:\ProgramData\flag1.txt`

3. **Frame 432**: `ipconfig /all`
   - Hostname: `WEBServer`
   - Domain: `coreaxis.corp`
   - **Interface 1 (Internal)**: 172.16.0.11/16
   - **Interface 2 (External)**: 192.168.216.173/24
   - DNS Server: 172.16.0.3

4. **Frame 438**: `net group "domain computers" /domain`
   - Enumerated 9 domain-joined computers

5. **Frame 480**: `net group "domain admins" /domain`
   - Found administrators: `Administrator`, `john.it`

6. **Frame 521**: `nltest /dclist:coreaxis.corp`
   - Identified DC: `CORE-DC.coreaxis.corp` (PDC)

7. **Frame 526**: `ping -n 1 core-dc.coreaxis.corp`
   - DC IP: 172.16.0.3

### Phase 4: Malware Deployment (Frames 576-659)
- **Frames 576-659**: 189 commands transferring base64-encoded PE executable
  - Method: `set /p=<base64_chunk> <nul >> C:\programdata\dns.txt`
  - File disguised as "dns.txt" to evade detection
  - Used native Windows PE format (MZ header visible in base64)

- **Frame 665** (inferred): `certutil -decode C:\programdata\dns.txt C:\programdata\dns.exe & C:\programdata\dns.exe`
  - Decodes base64 file to executable
  - Immediately executes payload

---

## Indicators of Compromise (IOCs)

### Network Indicators
| Type | Value | Description |
|------|-------|-------------|
| Attacker IP | 45.67.123.4 | Source of all malicious traffic |
| Victim IP (External) | 192.168.216.173 | Compromised web server (DMZ interface) |
| Victim IP (Internal) | 172.16.0.11 | Web server internal interface |
| Domain Controller | 172.16.0.3 / CORE-DC.coreaxis.corp | Target for further attacks |
| MAC Address | 00-0C-29-F9-B9-C9 (Ethernet0) | Web server |
| MAC Address | 00-0C-29-F9-B9-D3 (Ethernet1) | Web server |

### Web Indicators
| Type | Value | Description |
|------|-------|-------------|
| Vulnerable Endpoint | `/NotificationPortal/Send.aspx` | File upload functionality |
| Webshell Path | `/NotificationPortal/Uploads/401.aspx` | Deployed webshell |
| Upload Directory | `/NotificationPortal/Uploads/` | File storage location |
| Decoy File | `osos.jpg` | Initial upload test |
| Session Cookie | `ASP.NET_SessionId=uctv2pdgyy2h32h15esn4x3t` | Attacker's session |

### File Indicators
| File Path | Description | Hash/Characteristics |
|-----------|-------------|---------------------|
| `C:\ProgramData\dns.txt` | Base64-encoded malware | Contains PE executable |
| `C:\ProgramData\dns.exe` | Decoded malware | Windows PE executable |
| `C:\ProgramData\flag1.txt` | Test file | Contains "flag{found_command1_" |
| `/NotificationPortal/Uploads/401.aspx` | Webshell | ASP.NET C# webshell |

### Webshell Characteristics
```
Encryption: XOR-based obfuscation
Auth Key: "zxc!" (command decryption)
Response Key: "5eCuR3" (output encryption)
Hardcoded Auth Token: "WTghY1AyenE=" (base64)
Parameters: "auth" (authentication), "data" (command)
Language: ASP.NET C# (.aspx)
Capabilities: Command execution via cmd.exe /c
```

### Domain/User Information
| Type | Value |
|------|-------|
| Domain | coreaxis.corp |
| Compromised User | websvc |
| Domain Admins | Administrator, john.it |
| Hostname | WEBServer |
| DNS Suffix | coreaxis.corp, localdomain |

### Domain Computers Enumerated
```
DEV01$, FILES01$, FIN01$, FIN02$, HR01$, IT01$,
SQLSERVER$, WEBSERVER$, WEBSERVER-TEST$
```

---

## Attack Techniques (MITRE ATT&CK)

| Tactic | Technique | ID |
|--------|-----------|-----|
| Initial Access | Exploit Public-Facing Application | T1190 |
| Execution | Command and Scripting Interpreter: PowerShell/Cmd | T1059 |
| Persistence | Server Software Component: Web Shell | T1505.003 |
| Defense Evasion | Obfuscated Files or Information | T1027 |
| Defense Evasion | Masquerading | T1036 |
| Discovery | System Information Discovery | T1082 |
| Discovery | System Network Configuration Discovery | T1016 |
| Discovery | Domain Trust Discovery | T1482 |
| Discovery | Remote System Discovery | T1018 |
| Command and Control | Web Protocols | T1071.001 |
| Lateral Movement | Internal Proxying (potential) | T1090.001 |

---

## Vulnerability Details

**CVE**: Not assigned (Application-specific vulnerability)

**Vulnerability Type**: Unrestricted File Upload

**Affected Component**: `/NotificationPortal/Send.aspx`

**Description**: The application's file upload functionality fails to:
1. Validate file extensions (allows .aspx upload)
2. Verify file content/MIME type
3. Store uploaded files outside webroot
4. Prevent execution of uploaded files

**Exploitation**:
- Attacker uploads malicious ASPX webshell disguised as attachment
- Server stores file in web-accessible directory
- Attacker accesses uploaded file directly via HTTP GET/POST
- Webshell executes with IIS application pool privileges

---

## Commands Executed (Summary)

```
1. whoami /all
2. echo flag{found_command1_ > flag1.txt
3. echo flag{found_command1_ > C:\ProgramData\flag1.txt
4. ipconfig /all
5. net group "domain computers" /domain
6. net group "domain admins" /domain
7. nltest /dclist:coreaxis.corp
8. ping -n 1 core-dc.coreaxis.corp
9-197. set /p=<base64> <nul >> C:\programdata\dns.txt (189 commands)
198. certutil -decode C:\programdata\dns.txt C:\programdata\dns.exe & C:\programdata\dns.exe
```

**Total Commands**: 198 POST requests to webshell

---

## Recommendations

### Immediate Actions
1. **Isolate** WEBServer (192.168.216.173) from network
2. **Block** attacker IP: 45.67.123.4
3. **Hunt** for IOCs across environment:
   - Search for files: `401.aspx`, `dns.txt`, `dns.exe`
   - Check for unauthorized file uploads in `/NotificationPortal/Uploads/`
   - Review logs for session: `uctv2pdgyy2h32h15esn4x3t`
4. **Reset** credentials for:
   - `websvc` account
   - `Administrator` and `john.it` (compromised visibility)
5. **Forensic imaging** of WEBServer before remediation

### Remediation
1. **Remove** webshell and malware:
   ```
   C:\ProgramData\dns.txt
   C:\ProgramData\dns.exe
   <webroot>\NotificationPortal\Uploads\401.aspx
   ```
2. **Patch** file upload vulnerability:
   - Implement whitelist-based file extension validation
   - Verify file content matches extension (magic bytes)
   - Store uploads outside webroot
   - Implement anti-virus scanning on upload
   - Set non-executable permissions on upload directory

### Long-term Security
1. **Web Application Firewall (WAF)** to detect/block webshell uploads
2. **Restrict** outbound connectivity from web servers
3. **Segment** DMZ from internal network (least privilege)
4. **Monitor** for suspicious certutil usage
5. **Implement** File Integrity Monitoring (FIM)
6. **Review** service account privileges (websvc has SeImpersonate)
7. **Enable** detailed logging for file uploads
8. **Conduct** code review of NotificationPortal application

---

## Artifacts Generated

1. `webshell_401.aspx` - Extracted webshell source code
2. `webshell_commands.txt` - All decoded commands (198 entries)
3. `decode_webshell.py` - Python decoder for webshell traffic
4. `extract_webshell_traffic.sh` - Extraction script
5. `osos.jpg` - Decoy image file uploaded by attacker
6. `frame362_upload.bin` - Raw upload data (osos.jpg)
7. `frame395_upload.bin` - Raw upload data (401.aspx webshell)

---

**Analysis Date**: 2025-10-05
**Analyst**: CTF Participant
**PCAP File**: WebServer.pcap (850 kB, 1962 packets)
**Capture Duration**: 2025-09-26 15:28:41 - 15:43:21 (880 seconds)
