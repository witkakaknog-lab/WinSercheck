# Contributing & Testing Feedback

Thanks for helping test **WinSercheck** (`v0.1-dev`)!

## How You Can Help
- **Test on different Windows Server versions** (2016, 2019, 2022, 2025) and roles (AD DS, Hyper-V, Failover Cluster, SQL, IIS, RDS, File/DFS, vendor app servers).
- **Report false positives** (e.g., Windows built-in services that sit stopped by design, or hardening checks that behave differently on specific builds).
- **Suggest AV/EDR or Database signatures** by sharing the service name and product name.

## Before Opening an Issue
1. **Sanitize any output or screenshots** — remove real domain names, IPs, hostnames, and company identifiers.
2. Include your **Windows Server version & build** (e.g., Windows Server 2022 Build 20348) and whether you ran as Administrator.
3. Keep code contributions **C# 5 compatible** so `Build.cmd` continues to compile cleanly with Windows' built-in `.NET Framework 4.x` `csc.exe` with zero NuGet packages and zero PowerShell.
