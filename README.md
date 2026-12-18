# WinSercheck

&lt;p&gt;
  &lt;a href=&quot;https://github.com/witkakaknog-lab/WinSercheck/releases/download/v0.3.0-dev/WinSercheck.exe&quot;&gt;&lt;img src=&quot;https://img.shields.io/badge/Download-WinSercheck.exe_(v0.3.0--dev)-2563eb?style=for-the-badge&amp;logo=windows&quot; alt=&quot;Download WinSercheck.exe&quot;&gt;&lt;/a&gt;
  &lt;a href=&quot;https://witkakaknog-lab.github.io/WinSercheck/sample_report.html&quot;&gt;&lt;img src=&quot;https://img.shields.io/badge/Live_Demo-Sample_Report-10b981?style=for-the-badge&quot; alt=&quot;Live Sample Report&quot;&gt;&lt;/a&gt;
  &lt;a href=&quot;https://github.com/witkakaknog-lab/WinSercheck/releases&quot;&gt;&lt;img src=&quot;https://img.shields.io/badge/GitHub-Releases_%26_SHA256-334155?style=for-the-badge&amp;logo=github&quot; alt=&quot;Releases&quot;&gt;&lt;/a&gt;
&lt;/p&gt;

> **Status:** `v0.3-dev` (In Development) — Actively looking for sysadmin testing and feedback across Windows Server 2016 / 2019 / 2022 / 2025 environments. *(Note: Because `WinSercheck.exe` is an unsigned open-source binary, Edge/SmartScreen may warn it isn't commonly downloaded—click **Keep**, or download `WinSercheck_Source.zip` and run `Build.cmd` to compile locally.)*

A lightweight, **read-only**, **zero-PowerShell** Windows Server inspection tool built in a single C# source file. Just run it with zero flags to generate one self-contained offline HTML report (with embedded JSON) for **troubleshooting**, **daily health checks**, and **pre-migration audits**—or scan multiple servers remotely with `--target`.

---

## Why This Tool?

- **Zero PowerShell Execution:** Runs as a native compiled `.exe` using Windows APIs directly (WMI/CIM, Registry, `EventLogReader`, `iphlpapi.dll`, `X509Store`, `ServiceController`, Task Scheduler COM). Works even where PowerShell is restricted by Constrained Language Mode, AppLocker, or EDR policies.
- **1-Click Simplicity + Optional Remote Mode:** Double-click or run `WinSercheck.exe` with zero flags for an instant local audit, or pass `--target SRV01,SRV02` to scan remote servers agentlessly over WMI/RPC.
- **Tiny Footprint & Zero Dependencies:** The entire project is **2 files** (`WinSercheck.cs` + `Build.cmd`). It compiles in ~2 seconds using the `.NET Framework 4.x` compiler (`csc.exe`) already built into Windows—producing a single **~100 KB `.exe`** with zero NuGet packages and zero SDK downloads.
- **100% Read-Only & Offline:** Makes zero changes to the server and requires no internet connection. Outputs a single standalone `.html` file with a **0–100 Health Score**, **Executive Summary of Findings**, sticky searchable sidebar, Light/Dark mode, and an embedded JSON snapshot (click **Export JSON** anytime).
- **Inspect Before You Run:** Because the entire codebase is one readable `.cs` file, admins can audit every line and compile it locally in seconds.

---

## What It Collects

1. **Executive Summary of Findings & 0–100 Health Score** — Prioritized Critical/Warning action list with recommendations and one-click `See ->` jump links to each section.
2. **System Hardware, Storage & Network** — OS/build, CPU, RAM usage, uptime, last installed hotfix & patch age alerts (`>60d` Warn / `>120d` Crit), pending reboot status + reason (`CBS`, `Windows Update`, `Pending File Rename`), disk free space, and active NICs/IPs/DNS.
3. **Daily Health: 24h Event Logs, Antivirus / EDR & Time Sync**
   - Fast XPath-filtered **Critical & Error** events from `System` and `Application` logs (last 24 hours), deduplicated and grouped by Event ID + Source with occurrence counts.
   - **Microsoft Defender** (`MSFT_MpComputerStatus` + signature age) and automatic detection of 20 common enterprise **AV / EDR** agents (CrowdStrike, SentinelOne, Carbon Black, Defender for Endpoint, Trellix/McAfee, Trend Micro, Sophos, Symantec, ESET, Kaspersky, Cortex XDR, Bitdefender, Rapid7, Wazuh).
   - **W32Time / NTP** service state, sync type, and configured NTP servers.
4. **Vendor Application Footprint**
   - Installed 64-bit & 32-bit software (vendor vs. Microsoft).
   - Listening **TCP & UDP ports mapped to owning PID, process name, and executable path** (`iphlpapi.dll` locally, `root\StandardCimv2` remotely).
   - **Vendor Services, Custom Service Accounts & Stopped Automatic Services** (placed right above Windows Roles & Features).
5. **Windows Roles, Features & Auto-Detected Modules**
   - Full `Win32_ServerFeature` inventory plus auto-detected deep checks for **AD DS**, **DNS & DHCP**, **File Server & DFS**, **IIS**, **Hyper-V**, **Failover Clustering**, **Databases** (SQL Server, PostgreSQL, MySQL, MariaDB, Oracle, MongoDB), **RDS**, **AD CS**, **WSUS / Print / SNMP**.
6. **Security & Operations**
   - 18-point **Security Hardening Baseline** (SMBv1, SMB signing, NTLMv2, WDigest, LSA Protection, TLS 1.0/1.1/1.2, WinRM, RDP NLA, PowerShell logging, UAC, Firewall profiles).
   - `LocalMachine\My` **SSL Certificates** with expiration alerts + **Custom Inbound Firewall Rules**.
   - **Local Administrators** (`S-1-5-32-544`), **Custom SMB Shares**, **Custom System Environment Variables & PATH**.
   - **Registry Startup Items**, **Custom Scheduled Tasks**, and active `drivers\etc\hosts` entries.

---

## Quick Start

### Option 1: Direct Download (Fastest — No Build Required)

1. Download **`WinSercheck.exe`** from the [Releases page](https://github.com/witkakaknog-lab/WinSercheck/releases) (compiled automatically via GitHub Actions, with `SHA256SUMS.txt` included).
2. Copy `WinSercheck.exe` to your Windows Server (or admin jump host) and run it from an **elevated Command Prompt (Run as Administrator)**:

```cmd
WinSercheck.exe
```

### Option 2: Build From Source (Inspect & Compile Yourself)

1. Download or clone this repository on any Windows 10/11 or Windows Server machine.
2. Double-click **`Build.cmd`** to compile `WinSercheck.exe` (~100 KB) locally using Windows' built-in `.NET Framework 4.x` `csc.exe`.

---

## Agentless Remote Scanning (`--target` & `--targets-file`)

Scan one or more remote Windows Servers directly from your admin workstation or jump host—**no agent installation, no files copied to target servers, and no PowerShell**.

```cmd
REM Scan a single remote server
WinSercheck.exe --target APP-SRV01

REM Scan multiple remote servers (comma- or semicolon-separated) and save to one folder
WinSercheck.exe --target APP-SRV01,SQL-SRV01,DC01.corp.local --out C:\Reports

REM Scan a list of servers from a text file + export standalone JSON files
WinSercheck.exe --targets-file servers.txt --out C:\Reports --json
```

**Example `servers.txt`** (one hostname, FQDN, or IP per line; blank lines and `#` comments are ignored):

```text
# Production Web & App Servers
APP-SRV01
APP-SRV02
SQL-SRV01.corp.local
```

### Remote Scan Requirements & Notes

- **Credentials:** Run from an elevated Command Prompt under an account with **Local Administrator** rights on the target servers (for example, a domain admin or delegated server admin account).
- **Network / Firewall Ports:**
  - **WMI / DCOM** (TCP 135 + dynamic RPC ports 49152–65535) — required for OS, hardware, disks, services, roles, Defender, and remote listening ports (`root\StandardCimv2` on Windows Server 2012+).
  - **Remote Registry & SMB** (TCP 445 + `RemoteRegistry` service) — used for installed software, custom firewall rules, security hardening baseline, SSL certs, and `ADMIN$` access (`etc\hosts`, IIS `applicationHost.config`).
  - **Remote Event Log & Task Scheduler** (RPC) — used for 24h Critical/Error events and custom scheduled tasks.
- **Graceful Degradation:** If a target blocks Remote Registry, Event Log RPC, or `ADMIN$`, `WinSercheck` continues the scan, skips only the blocked checks (avoiding false-positive hardening failures), and displays a **Remote Scan Notes** banner at the top of that server's report. If a server is unreachable, it logs the error and continues to the next target in the batch.

---

## Optional CLI Flags

| Flag | Description |
| --- | --- |
| *(none)* | Runs a local scan and saves `<hostname>_winsercheck_<timestamp>.html` in the current folder |
| `--target <hosts>` / `-t` | Comma- or semicolon-separated remote hostnames, FQDNs, or IPs to scan agentlessly |
| `--targets-file <path>` | Text file with one target host per line (`#` comments supported) |
| `--out <folder>` | Output directory for generated HTML/JSON reports (supports UNC paths like `\\fileserver\Reports`) |
| `--json` | Also write a standalone `.json` snapshot alongside each `.html` report |
| `--help` / `-h` | Display CLI usage summary |

---

## Sample Report Preview

Preview the live sanitized demo report directly in your browser (search bar, status filters, sticky sidebar, Light/Dark mode, and **Export JSON**):

👉 **[Open Live Sample Report](https://witkakaknog-lab.github.io/WinSercheck/sample_report.html)** *(source file: [docs/sample\_report.html](https://www.google.com/search?q=docs%2Fsample_report.html))*

---

## Security & Privacy Notes

- **Read-Only:** This tool never writes to the Registry, never starts/stops services, and never modifies firewall, task, or system settings.
- **Handle Reports Carefully:** Generated HTML/JSON reports contain sensitive configuration details (local admins, service accounts, internal IPs, installed versions, firewall rules). Store reports in a restricted admin location and sanitize them before sharing externally.

---

## Roadmap & Feedback

This is `v0.3-dev` — your feedback directly shapes `v1.0`!
- [x] `v0.2-dev` — 0–100 Health Score, Executive Summary of Findings, Sticky Sidebar TOC & Light/Dark mode
- [x] `v0.3-dev` — Optional agentless remote scanning (`--target` & `--targets-file`)
- [ ] `--diff <before.html> <after.html>` mode for offline pre-/post-migration and patch drift comparison
- [ ] `--fleet <folder>` mode to aggregate multiple server reports into a single daily health dashboard
- [ ] Expanded enterprise AV/EDR and vendor database signatures

Found a bug, false positive, or missing Windows role/AV agent? Please open an **Issue** or start a **Discussion** on GitHub!

---

## License

Released under the [MIT License](https://www.google.com/search?q=LICENSE). Provided as-is without warranty—always test in a lab or non-production server first.
