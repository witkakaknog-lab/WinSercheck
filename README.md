# WinSercheck

<p>
  <a href="https://github.com/witkakaknog-lab/WinSercheck/releases/download/v0.2.0-dev/WinSercheck.exe"><img src="https://img.shields.io/badge/Download-WinSercheck.exe_(v0.2.0--dev)-2563eb?style=for-the-badge&logo=windows" alt="Download WinSercheck.exe"></a>
  <a href="https://witkakaknog-lab.github.io/WinSercheck/sample_report.html"><img src="https://img.shields.io/badge/Live_Demo-Sample_Report-10b981?style=for-the-badge" alt="Live Sample Report"></a>
  <a href="https://github.com/witkakaknog-lab/WinSercheck/releases"><img src="https://img.shields.io/badge/GitHub-Releases_%26_SHA256-334155?style=for-the-badge&logo=github" alt="Releases"></a>
</p>

> **Status:** `v0.2-dev` (In Development) — Actively looking for sysadmin testing and feedback across Windows Server 2016 / 2019 / 2022 / 2025 environments.
*(Note: Because `WinSercheck.exe` is an unsigned open-source binary, Edge/SmartScreen may warn it isn't commonly downloaded—click **Keep** or download `WinSercheck_Source.zip` and run `Build.cmd` to compile locally.)*

> **Status:** `v0.2-dev` (In Development) - Actively looking for sysadmin testing and feedback across Windows Server 2016 / 2019 / 2022 / 2025 environments.

A lightweight, **read-only**, **zero-PowerShell** Windows Server inspection tool built in a single C# source file. It generates one self-contained offline HTML report (with embedded JSON) to speed up **troubleshooting**, **daily health checks**, and **pre-migration audits**—especially on servers running third-party vendor applications.

---

## Why This Tool?

- **Zero PowerShell Execution:** Runs as a native compiled `.exe` using Windows APIs directly (WMI/CIM, Registry, `EventLogReader`, `iphlpapi.dll`, `X509Store`, `ServiceController`, Task Scheduler COM). Works even where PowerShell is blocked by Constrained Language Mode, AppLocker, or EDR policies.
- **Tiny Footprint & Zero Dependencies:** The entire project is **2 files** (`WinSercheck.cs` + `Build.cmd`). It compiles in ~2 seconds using the `.NET Framework 4.x` compiler (`csc.exe`) already built into Windows—producing a single **~100 KB `.exe`** with zero NuGet packages and zero SDK downloads.
- **100% Read-Only & Offline:** Makes zero changes to the server and requires no internet connection. Outputs a single standalone `.html` file with inline CSS/JS and an embedded JSON snapshot (click **Export JSON** in the header anytime).
- **Inspect Before You Run:** Because the entire codebase is one readable `.cs` file, admins can audit every line and compile it locally in seconds.

---

## What It Collects

1. **System Hardware, Storage & Network** — OS/build, CPU, RAM usage, uptime, last installed hotfix, pending reboot status + reason (`CBS`, `Windows Update`, `Pending File Rename`), disk free space, and active NICs/IPs/DNS.
2. **Daily Health: 24h Event Logs, Antivirus / EDR & Time Sync**
   - Fast XPath-filtered **Critical & Error** events from `System` and `Application` logs (last 24 hours), deduplicated and grouped by Event ID + Source with occurrence counts.
   - **Microsoft Defender** (`MSFT_MpComputerStatus` + signature age) and automatic detection of common enterprise **AV / EDR** agents (CrowdStrike, SentinelOne, Carbon Black, Defender for Endpoint, Trellix/McAfee, Trend Micro, Sophos, Symantec, ESET, Kaspersky, Cortex XDR, Bitdefender, Rapid7, Wazuh).
   - **W32Time / NTP** service state, sync type, and configured NTP servers.
3. **Vendor Application Footprint**
   - Installed 64-bit & 32-bit software (vendor vs. Microsoft).
   - Listening **TCP & UDP ports mapped to owning PID, process name, and executable path**.
   - **Vendor Services, Custom Service Accounts & Stopped Automatic Services** (placed right above Windows Roles & Features).
4. **Windows Roles, Features & Auto-Detected Modules**
   - Full `Win32_ServerFeature` inventory plus auto-detected deep checks for **AD DS**, **DNS & DHCP**, **File Server & DFS**, **IIS**, **Hyper-V**, **Failover Clustering**, **Databases** (SQL Server, PostgreSQL, MySQL, MariaDB, Oracle, MongoDB), **RDS**, **AD CS**, **WSUS / Print / SNMP**.
5. **Security & Operations**
   - 18-point **Security Hardening Baseline** (SMBv1, SMB signing, NTLMv2, WDigest, LSA Protection, TLS 1.0/1.1/1.2, WinRM, RDP NLA, PowerShell logging, UAC, Firewall profiles).
   - `LocalMachine\My` **SSL Certificates** with expiration alerts + **Custom Inbound Firewall Rules**.
   - **Local Administrators** (`S-1-5-32-544`), **Custom SMB Shares**, **Custom System Environment Variables & PATH**.
   - **Registry Startup Items**, **Custom Scheduled Tasks**, and active `drivers\etc\hosts` entries.

---

## Quick Start

### Option 1: Direct Download (Fastest - No Build Required)
1. Download **`WinSercheck.exe`** from the [Releases page](https://github.com/witkakaknog-lab/WinSercheck/releases) (compiled automatically via GitHub Actions, with `SHA256SUMS.txt` included).
2. Copy `WinSercheck.exe` to your Windows Server and run it from an **elevated Command Prompt (Run as Administrator)**:

```cmd
WinSercheck.exe
```

### Option 2: Build From Source (Inspect & Compile Yourself)
1. Download or clone this repository on any Windows 10/11 or Windows Server machine.
2. Double-click **`Build.cmd`** to compile `WinSercheck.exe` (~100 KB) locally using Windows built-in `.NET Framework 4.x` `csc.exe`.

### Optional CLI Flags

```cmd
REM Save the report to a specific folder
WinSercheck.exe --out C:\Reports

REM Also write a separate .json file alongside the combined .html report
WinSercheck.exe --out C:\Reports --json
```

---

## Sample Report Preview

A sanitized demo report is included at [`docs/sample_report.html`](docs/sample_report.html). Download and open it in any browser to test the search bar, status filters (`Fail` / `Warn` / `Pass` / `Vendor Only`), category tabs, and **Export JSON** button.

*(Tip: If you enable **GitHub Pages** on `/docs` in your repository settings, visitors can preview the sample report live in their browser.)*

---

## Security & Privacy Notes

- **Read-Only:** This tool never writes to the Registry, never starts/stops services, and never modifies firewall, task, or system settings.
- **Handle Reports Carefully:** Generated HTML/JSON reports contain sensitive configuration details (local admins, service accounts, internal IPs, installed versions, firewall rules). Store reports in a restricted admin location and sanitize them before sharing externally.

---

## Roadmap & Feedback

This is `v0.1-dev` — your feedback directly shapes `v1.0`! Planned next features:
- [ ] `--diff <before.html> <after.html>` mode for offline pre-/post-migration and patch drift comparison
- [ ] `--fleet <folder>` mode to aggregate multiple server reports into a single daily health dashboard
- [ ] Standard exit codes (`0` = Healthy, `1` = Warn, `2` = Fail) for RMM / Task Scheduler automation
- [ ] Expanded enterprise AV/EDR and vendor database signatures

Found a bug, false positive, or missing Windows role/AV agent? Please open an **Issue** or start a **Discussion** on GitHub!

---

## License

Released under the [MIT License](LICENSE). Provided as-is without warranty—always test in a lab or non-production server first.
