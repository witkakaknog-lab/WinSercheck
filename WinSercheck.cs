using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.DirectoryServices.ActiveDirectory;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;
using System.Text;
using System.Web.Script.Serialization;
using System.Xml.Linq;
using Microsoft.Win32;

[assembly: AssemblyTitle("WinSercheck")]
[assembly: AssemblyProduct("WinSercheck - Windows Server Config & Health Checker (In Development)")]
[assembly: AssemblyVersion("0.3.0.0")]
[assembly: AssemblyFileVersion("0.3.0.0")]
[assembly: AssemblyInformationalVersion("0.3.0-dev")]

namespace WinSercheck
{
    // =========================================================================
    // DATA MODELS (Single-File Compact Architecture)
    // =========================================================================
    public sealed class ServerReport
    {
        public string ReportVersion = "0.3.0-dev (In Development)";
        public string ScanMode = "Local";
        public List<string> ScanNotes = new List<string>();
        public string Hostname = Environment.MachineName;
        public string Domain = "";
        public string OsName = "";
        public string OsBuild = "";
        public string Cpu = "";
        public string Memory = "";
        public string LastPatch = "Unknown";
        public int LastPatchDaysAgo = -1;
        public int UptimeDays;
        public bool PendingReboot;
        public string PendingRebootReason = "None";
        public string TimeSyncType = "Unknown";
        public string NtpServer = "Not Configured";
        public string TimeServiceState = "Unknown";
        public string GeneratedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");

        public int HealthScore = 100;
        public int EventCriticalCount24h;
        public int EventErrorCount24h;
        public bool EventScanCapped;
        public string AvOverallStatus = "WARN";
        public string AvSummary = "Unknown";

        public List<FindingItem> Findings = new List<FindingItem>();
        public List<AvProductItem> AvProducts = new List<AvProductItem>();
        public List<EventLogSummaryItem> RecentEvents = new List<EventLogSummaryItem>();

        public List<InstalledFeatureItem> InstalledFeatures = new List<InstalledFeatureItem>();
        public List<VolumeInfo> Volumes = new List<VolumeInfo>();
        public List<NetworkInfo> Network = new List<NetworkInfo>();
        public List<SmbShareItem> Shares = new List<SmbShareItem>();
        public List<LocalAdminMember> LocalAdmins = new List<LocalAdminMember>();
        public List<EnvVarItem> EnvironmentVars = new List<EnvVarItem>();

        public List<ServiceDetailItem> VendorAndAlertServices = new List<ServiceDetailItem>();
        public List<ListeningPortItem> ListeningPorts = new List<ListeningPortItem>();
        public List<InstalledSoftwareItem> InstalledSoftware = new List<InstalledSoftwareItem>();
        public List<FirewallRuleItem> CustomFirewallRules = new List<FirewallRuleItem>();
        public List<CertificateItem> Certificates = new List<CertificateItem>();

        public List<HardeningCheck> Hardening = new List<HardeningCheck>();
        public List<RoleModuleReport> RoleModules = new List<RoleModuleReport>();
        public List<RegistryItem> Registry = new List<RegistryItem>();
        public List<ScheduledTaskItem> Tasks = new List<ScheduledTaskItem>();
        public List<HostsEntry> Hosts = new List<HostsEntry>();
    }

    public sealed class FindingItem { public string Severity = "WARN"; public string Category = ""; public string Finding = ""; public string Detail = ""; public string Recommendation = ""; public string SectionId = ""; }
    public sealed class AvProductItem { public string Product = ""; public string Component = ""; public string State = ""; public string Details = ""; public string Status = "INFO"; }
    public sealed class EventLogSummaryItem { public string LogName = ""; public string Level = ""; public int EventId; public string Source = ""; public int Count; public string LatestTime = ""; public string SampleMessage = ""; public string Status = "WARN"; }
    public sealed class InstalledFeatureItem { public int Id; public int ParentId; public string Name = ""; }
    public sealed class VolumeInfo { public string Drive = ""; public string Label = ""; public string FileSystem = ""; public double SizeGB; public double FreeGB; public double FreePercent; }
    public sealed class NetworkInfo { public string Nic = ""; public string IpAddress = ""; public string Gateway = ""; public string DnsServers = ""; public string DhcpMode = ""; }
    public sealed class SmbShareItem { public string Name = ""; public string Path = ""; public string Description = ""; public string Status = "INFO"; }
    public sealed class LocalAdminMember { public string Account = ""; public string AccountType = ""; public string DomainOrScope = ""; public string Status = "INFO"; }
    public sealed class EnvVarItem { public string Name = ""; public string Value = ""; public string Kind = ""; }
    public sealed class ServiceDetailItem { public string ServiceName = ""; public string DisplayName = ""; public string Category = ""; public string State = ""; public string StartMode = ""; public string RunAs = ""; public string BinaryPath = ""; public string Status = "PASS"; }
    public sealed class ListeningPortItem { public string Protocol = "TCP"; public string LocalAddress = ""; public int Port; public int Pid; public string ProcessName = ""; public string ExecutablePath = ""; public bool IsVendorProcess; public string Status = "INFO"; }
    public sealed class InstalledSoftwareItem { public string Name = ""; public string Version = ""; public string Publisher = ""; public string InstallDate = ""; public string InstallLocation = ""; public string Architecture = "64-bit"; public bool IsThirdParty; }
    public sealed class FirewallRuleItem { public string Name = ""; public string Action = ""; public string Protocol = ""; public string LocalPorts = "Any"; public string Program = "Any"; public string Profiles = "All"; public string Status = "INFO"; }
    public sealed class CertificateItem { public string Subject = ""; public string FriendlyName = ""; public string Issuer = ""; public string ExpiresOn = ""; public int DaysRemaining; public string ThumbprintShort = ""; public string Status = "PASS"; }
    public sealed class HardeningCheck { public string Category = ""; public string Control = ""; public string Current = ""; public string Recommended = ""; public string Status = "PASS"; }
    public sealed class RoleModuleReport { public string RoleName = ""; public string Status = "PASS"; public Dictionary<string, string> Summary = new Dictionary<string, string>(); public string TableTitle = ""; public List<string> Columns = new List<string>(); public List<List<string>> Rows = new List<List<string>>(); }
    public sealed class RegistryItem { public string Setting = ""; public string Value = ""; public string Status = "PASS"; }
    public sealed class ScheduledTaskItem { public string Name = ""; public string Path = ""; public string State = ""; public string RunAs = ""; public string Action = ""; public string LastRun = ""; public string ResultHex = "N/A"; public string Status = "PASS"; }
    public sealed class HostsEntry { public string IpAddress = ""; public string Hostnames = ""; public string Comment = ""; }
    internal sealed class ProcInfo { public string Name = ""; public string Path = ""; }

    internal sealed class TargetSession : IDisposable
    {
        public string TargetHost = "";
        public bool IsRemote;
        public string ShortMachineName = Environment.MachineName;
        public string WindowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        public ManagementScope Cimv2Scope;
        public RegistryKey HklmBase;
        public bool HklmAvailable;
        private bool _hklmAttempted;
        public List<string> Notes = new List<string>();

        public TargetSession(string target)
        {
            string t = (target ?? "").Trim();
            if (t.Length > 0 && !string.Equals(t, ".", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(t, "localhost", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(t, Environment.MachineName, StringComparison.OrdinalIgnoreCase))
            {
                IsRemote = true;
                TargetHost = t;
                ShortMachineName = t.Split('.')[0];
                WindowsDir = @"C:\Windows";
            }
        }

        public ManagementScope GetScope(string wmiNamespace, bool packetPrivacy)
        {
            string path = IsRemote ? (@"\\" + TargetHost + @"\" + wmiNamespace) : (@"\\.\" + wmiNamespace);
            if (!IsRemote && !packetPrivacy) return new ManagementScope(path);
            var opt = new ConnectionOptions();
            opt.Impersonation = ImpersonationLevel.Impersonate;
            opt.Authentication = packetPrivacy ? AuthenticationLevel.PacketPrivacy : AuthenticationLevel.Default;
            opt.Timeout = TimeSpan.FromSeconds(15);
            return new ManagementScope(path, opt);
        }

        public void ConnectPrimary()
        {
            Cimv2Scope = GetScope(@"root\cimv2", false);
            Cimv2Scope.Connect();
        }

        public ManagementObjectSearcher QueryWmi(string wql)
        {
            return new ManagementObjectSearcher(Cimv2Scope, new ObjectQuery(wql));
        }

        public RegistryKey OpenHklmSubKey(string subPath)
        {
            EnsureHklm();
            if (!HklmAvailable || HklmBase == null) return null;
            try { return HklmBase.OpenSubKey(subPath); }
            catch { return null; }
        }

        public void EnsureHklm()
        {
            if (_hklmAttempted) return;
            _hklmAttempted = true;
            try
            {
                HklmBase = IsRemote
                    ? RegistryKey.OpenRemoteBaseKey(RegistryHive.LocalMachine, TargetHost, RegistryView.Registry64)
                    : RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                HklmAvailable = (HklmBase != null);
            }
            catch (Exception ex)
            {
                HklmAvailable = false;
                if (IsRemote)
                    AddNote("Remote Registry unavailable on " + TargetHost + " (" + ex.Message + "). Ensure RemoteRegistry service is enabled and TCP 445 is open; registry-based software, firewall, and hardening checks were skipped.");
            }
        }

        public void AddNote(string note)
        {
            if (string.IsNullOrWhiteSpace(note)) return;
            if (!Notes.Contains(note)) Notes.Add(note);
        }

        public void Dispose()
        {
            if (HklmBase != null)
            {
                try { HklmBase.Dispose(); } catch { }
                HklmBase = null;
            }
        }
    }

    // =========================================================================
    // MAIN PROGRAM & ALL NATIVE COLLECTORS IN ONE SELF-CONTAINED FILE
    // =========================================================================
    public static class Program
    {
        private const int AF_INET = 2;
        private const int TCP_TABLE_OWNER_PID_LISTENER = 3;
        private const int UDP_TABLE_OWNER_PID = 1;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedUdpTable(IntPtr pUdpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID { public uint state; public uint localAddr; public uint localPort; public uint remoteAddr; public uint remotePort; public uint owningPid; }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_UDPROW_OWNER_PID { public uint localAddr; public uint localPort; public uint owningPid; }

        private static readonly HashSet<string> StandardEnvNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "ComSpec", "DriverData", "NUMBER_OF_PROCESSORS", "OS", "Path", "PATHEXT",
            "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "PROCESSOR_LEVEL", "PROCESSOR_REVISION",
            "PSModulePath", "TEMP", "TMP", "USERNAME", "windir", "ZES_ENABLE_SYSMAN"
        };

        private static readonly HashSet<string> IdleAutoStopWhitelist = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "edgeupdate", "gupdate", "MapsBroker", "RemoteRegistry", "ShellHWDetection",
            "sppsvc", "TrustedInstaller", "WbioSrvc", "CDPSvc", "tiledatamodelsvc", "uhssvc",
            "DoSvc", "ClipSVC"
        };

        private static readonly HashSet<string> StandardServiceAccounts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "LocalSystem", "NT AUTHORITY\\LocalService", "NT AUTHORITY\\NetworkService", ""
        };

        private static readonly HashSet<int> OkTaskCodes = new HashSet<int> { 0, 267009, 267011 };

        private static readonly string[][] KnownAvServices = new string[][]
        {
            new string[] { "CSFalconService", "CrowdStrike Falcon" },
            new string[] { "SentinelAgent", "SentinelOne" },
            new string[] { "CbDefense", "VMware Carbon Black" },
            new string[] { "CarbonBlack", "VMware Carbon Black" },
            new string[] { "Sense", "Microsoft Defender for Endpoint (EDR)" },
            new string[] { "McShield", "Trellix / McAfee Endpoint Security" },
            new string[] { "mfemms", "Trellix / McAfee Endpoint Security" },
            new string[] { "masvc", "Trellix / McAfee Agent" },
            new string[] { "ds_agent", "Trend Micro Deep Security / Vision One" },
            new string[] { "ntrtscan", "Trend Micro Apex One / OfficeScan" },
            new string[] { "TmListen", "Trend Micro Apex One" },
            new string[] { "SAVService", "Sophos Endpoint" },
            new string[] { "Sophos Endpoint Defense Service", "Sophos Endpoint Defense" },
            new string[] { "SepMasterService", "Symantec / Broadcom Endpoint Protection" },
            new string[] { "ekrn", "ESET Server Security" },
            new string[] { "AVP", "Kaspersky Endpoint Security" },
            new string[] { "cyserver", "Palo Alto Cortex XDR" },
            new string[] { "EPSecurityService", "Bitdefender GravityZone" },
            new string[] { "ir_agent", "Rapid7 Insight Agent" },
            new string[] { "WazuhSvc", "Wazuh Agent" }
        };

        private static TargetSession _ctx;

        public static int Main(string[] args)
        {
            string outputDir = Directory.GetCurrentDirectory();
            bool separateJson = false;
            var targets = new List<string>();
            var seenTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (Eq(a, "--help") || Eq(a, "-h") || Eq(a, "/?"))
                {
                    PrintUsage();
                    return 0;
                }
                else if (Eq(a, "--out") && i + 1 < args.Length) outputDir = args[++i];
                else if (Eq(a, "--json")) separateJson = true;
                else if ((Eq(a, "--target") || Eq(a, "-t")) && i + 1 < args.Length)
                {
                    AddTargetsFromString(args[++i], targets, seenTargets);
                }
                else if (Eq(a, "--targets-file") && i + 1 < args.Length)
                {
                    string tf = args[++i];
                    if (!File.Exists(tf))
                    {
                        Console.Error.WriteLine("[ERROR] Targets file not found: " + tf);
                        return 1;
                    }
                    foreach (string line in File.ReadAllLines(tf))
                    {
                        string clean = line.Trim();
                        if (clean.Length == 0 || clean.StartsWith("#")) continue;
                        AddTargetsFromString(clean, targets, seenTargets);
                    }
                }
            }

            if (targets.Count == 0) targets.Add("");

            Directory.CreateDirectory(outputDir);
            Console.WriteLine("Running WinSercheck [v0.3-dev | In Development] (native mode - zero PowerShell)...");

            int okCount = 0;
            int failCount = 0;
            for (int i = 0; i < targets.Count; i++)
            {
                if (targets.Count > 1)
                    Console.WriteLine(string.Format("[{0}/{1}] Target: {2}", i + 1, targets.Count, targets[i].Length == 0 ? Environment.MachineName : targets[i]));
                if (RunScanForTarget(targets[i], outputDir, separateJson)) okCount++;
                else failCount++;
            }

            if (targets.Count > 1)
                Console.WriteLine(string.Format("Batch complete: {0}/{1} succeeded, {2} failed.", okCount, targets.Count, failCount));

            return failCount == 0 ? 0 : 1;
        }

        private static void PrintUsage()
        {
            Console.WriteLine("WinSercheck v0.3-dev (In Development) - Zero-PowerShell Windows Server Health & Config Checker");
            Console.WriteLine("Usage:");
            Console.WriteLine("  WinSercheck.exe                                        Local scan (default, zero input)");
            Console.WriteLine("  WinSercheck.exe --target SRV01,SRV02                   Agentless remote scan via WMI/RPC");
            Console.WriteLine("  WinSercheck.exe --targets-file servers.txt             Scan hosts listed one per line");
            Console.WriteLine("  WinSercheck.exe --out C:\\Reports --json                Custom output folder + standalone JSON");
        }

        private static void AddTargetsFromString(string raw, List<string> targets, HashSet<string> seen)
        {
            if (string.IsNullOrWhiteSpace(raw)) return;
            foreach (string part in raw.Split(new char[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string host = part.Trim();
                if (host.Length > 0 && seen.Add(host)) targets.Add(host);
            }
        }

        private static bool RunScanForTarget(string targetHost, string outputDir, bool separateJson)
        {
            using (_ctx = new TargetSession(targetHost))
            {
                var report = new ServerReport();
                if (_ctx.IsRemote)
                {
                    report.Hostname = _ctx.TargetHost;
                    report.ScanMode = "Remote (Agentless via WMI/RPC from " + Environment.MachineName + ")";
                    Console.WriteLine("Connecting to remote server " + _ctx.TargetHost + " via WMI/DCOM...");
                }
                else
                {
                    report.ScanMode = "Local";
                }

                try
                {
                    _ctx.ConnectPrimary();
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("[ERROR] Cannot connect to " + (_ctx.IsRemote ? _ctx.TargetHost : Environment.MachineName) + " via WMI/DCOM: " + ex.Message);
                    if (_ctx.IsRemote)
                        Console.Error.WriteLine("        Verify admin credentials, DNS/network reachability, and firewall rules (TCP 135 + dynamic RPC ports).");
                    return false;
                }

                _ctx.EnsureHklm();

                CollectCore(report);
                CollectDailyHealthAndAv(report);
                var features = DetectFeatures(report);
                CollectVendorAndApps(report);
                CollectSecurityAndRegistry(report, features);
                CollectScheduledTasks(report);
                CollectHostsFile(report);
                CollectRoleModules(report, features);
                report.ScanNotes = new List<string>(_ctx.Notes);
                EvaluateFindings(report);

                var serializer = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
                string jsonText = serializer.Serialize(report);

                string safeHost = SanitizeFileName(report.Hostname.Split('.')[0]);
                string stamp = DateTime.Now.ToString("yyyyMMdd_HHmm");
                string htmlPath = Path.Combine(outputDir, safeHost + "_winsercheck_" + stamp + ".html");

                File.WriteAllText(htmlPath, BuildHtml(report, jsonText), Encoding.UTF8);
                Console.WriteLine("[OK] Combined HTML+JSON report written: " + htmlPath);

                if (separateJson)
                {
                    string jsonPath = Path.Combine(outputDir, safeHost + "_winsercheck_" + stamp + ".json");
                    File.WriteAllText(jsonPath, jsonText, Encoding.UTF8);
                    Console.WriteLine("[OK] Separate JSON file written:        " + jsonPath);
                }

                int critF = report.Findings.Count(delegate(FindingItem f) { return f.Severity == "FAIL"; });
                int warnF = report.Findings.Count(delegate(FindingItem f) { return f.Severity == "WARN"; });
                int vendorApps = report.InstalledSoftware.Count(delegate(InstalledSoftwareItem a) { return a.IsThirdParty; });
                int vendorSvcs = report.VendorAndAlertServices.Count(delegate(ServiceDetailItem s) { return s.Category.StartsWith("Vendor"); });

                Console.WriteLine(string.Format(
                    "Summary: {0} | Health: {1}/100 ({2} Crit, {3} Warn) | 24h Events: {4} Crit/{5} Err | AV: {6} | Vendor Apps: {7} | Vendor Svcs: {8}",
                    report.Hostname, report.HealthScore, critF, warnF, report.EventCriticalCount24h, report.EventErrorCount24h, report.AvSummary, vendorApps, vendorSvcs));
                return true;
            }
        }

        // =====================================================================
        // 1. CORE OS, HARDWARE, STORAGE, NETWORK, SHARES, ADMINS & ENV
        // =====================================================================
        private static void CollectCore(ServerReport report)
        {
            try
            {
                using (var s = _ctx.QueryWmi("SELECT Caption, BuildNumber, LastBootUpTime, TotalVisibleMemorySize, FreePhysicalMemory, WindowsDirectory FROM Win32_OperatingSystem"))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        report.OsName = Str(o["Caption"], "Windows Server");
                        report.OsBuild = Str(o["BuildNumber"]);
                        string wd = Str(SafeWmi(o, "WindowsDirectory"));
                        if (wd.Length > 0) _ctx.WindowsDir = wd;
                        string bootRaw = Str(o["LastBootUpTime"]);
                        if (bootRaw.Length > 0)
                        {
                            DateTime boot = ManagementDateTimeConverter.ToDateTime(bootRaw);
                            report.UptimeDays = Math.Max(0, (int)(DateTime.Now - boot).TotalDays);
                        }
                        double totalKb = ToDouble(o["TotalVisibleMemorySize"]);
                        double freeKb = ToDouble(o["FreePhysicalMemory"]);
                        if (totalKb > 0)
                        {
                            double totalGb = Math.Round(totalKb / 1024.0 / 1024.0, 1);
                            int usedPct = (int)Math.Round(((totalKb - freeKb) / totalKb) * 100.0);
                            report.Memory = totalGb + " GB (" + usedPct + "% used)";
                        }
                    }
                }
            }
            catch { }

            try
            {
                using (var s = _ctx.QueryWmi("SELECT Domain, Name, PartOfDomain FROM Win32_ComputerSystem"))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        bool inDom = ToBool(o["PartOfDomain"]);
                        report.Domain = Str(o["Domain"], _ctx.IsRemote ? "" : Environment.UserDomainName);
                        string name = Str(o["Name"], _ctx.ShortMachineName);
                        if (name.Length > 0) _ctx.ShortMachineName = name;
                        report.Hostname = (inDom && report.Domain.Length > 0) ? (name + "." + report.Domain) : name;
                    }
                }
            }
            catch { }

            try
            {
                using (var s = _ctx.QueryWmi("SELECT Name, NumberOfLogicalProcessors FROM Win32_Processor"))
                {
                    int logical = 0;
                    string cpu = "";
                    foreach (ManagementObject o in s.Get())
                    {
                        cpu = Str(o["Name"], cpu);
                        logical += ToInt(o["NumberOfLogicalProcessors"]);
                    }
                    report.Cpu = logical > 0 ? (logical + " vCPU (" + cpu + ")") : cpu;
                }
            }
            catch { }

            try
            {
                using (var s = _ctx.QueryWmi("SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering"))
                {
                    DateTime latest = DateTime.MinValue;
                    string latestId = "";
                    int count = 0;
                    foreach (ManagementObject o in s.Get())
                    {
                        count++;
                        DateTime dt;
                        if (DateTime.TryParse(Str(o["InstalledOn"]), out dt) && dt > latest)
                        {
                            latest = dt;
                            latestId = Str(o["HotFixID"]);
                        }
                    }
                    if (latest > DateTime.MinValue)
                    {
                        report.LastPatchDaysAgo = Math.Max(0, (int)(DateTime.Now - latest).TotalDays);
                        report.LastPatch = latest.ToString("yyyy-MM-dd") + " (" + latestId + ", " + report.LastPatchDaysAgo + "d ago)";
                    }
                    else if (count > 0) report.LastPatch = count + " hotfix(es) installed";
                }
            }
            catch { }

            try
            {
                using (var s = _ctx.QueryWmi("SELECT DeviceID, VolumeName, FileSystem, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType = 3"))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        double sz = Math.Round(ToDouble(o["Size"]) / 1073741824.0, 1);
                        double fr = Math.Round(ToDouble(o["FreeSpace"]) / 1073741824.0, 1);
                        double pct = sz > 0 ? Math.Round((fr / sz) * 100.0, 1) : 0;
                        report.Volumes.Add(new VolumeInfo { Drive = Str(o["DeviceID"]), Label = Str(o["VolumeName"], "Local Disk"), FileSystem = Str(o["FileSystem"], "NTFS"), SizeGB = sz, FreeGB = fr, FreePercent = pct });
                    }
                }
            }
            catch { }

            try
            {
                using (var s = _ctx.QueryWmi("SELECT Description, IPAddress, DefaultIPGateway, DNSServerSearchOrder, DHCPEnabled FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE"))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        string[] rawIps = o["IPAddress"] as string[] ?? new string[0];
                        var ipv4 = rawIps.Where(delegate(string ip) { return !Has(ip, ":"); }).ToArray();
                        string[] gws = o["DefaultIPGateway"] as string[] ?? new string[0];
                        string[] dns = o["DNSServerSearchOrder"] as string[] ?? new string[0];
                        report.Network.Add(new NetworkInfo
                        {
                            Nic = Str(o["Description"], "NIC"),
                            IpAddress = ipv4.Length > 0 ? string.Join(", ", ipv4) : "None",
                            Gateway = gws.Length > 0 ? string.Join(", ", gws) : "None",
                            DnsServers = dns.Length > 0 ? string.Join(", ", dns) : "None",
                            DhcpMode = ToBool(o["DHCPEnabled"]) ? "DHCP" : "Static"
                        });
                    }
                }
            }
            catch { }

            // All Custom SMB Shares
            try
            {
                using (var s = _ctx.QueryWmi("SELECT Name, Path, Description FROM Win32_Share WHERE Type = 0"))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        string name = Str(o["Name"]);
                        if (name.Length == 0) continue;
                        if (name.EndsWith("$") && (name.Length == 2 || Eq(name, "ADMIN$") || Eq(name, "IPC$"))) continue;
                        report.Shares.Add(new SmbShareItem { Name = name, Path = Str(o["Path"]), Description = Str(o["Description"]), Status = "INFO" });
                    }
                }
            }
            catch { }

            // Local Administrators (SID S-1-5-32-544)
            try
            {
                using (var s = _ctx.QueryWmi("SELECT * FROM Win32_Group WHERE LocalAccount = TRUE AND SID = 'S-1-5-32-544'"))
                {
                    foreach (ManagementObject grp in s.Get())
                    {
                        using (var members = grp.GetRelated("Win32_Account", null, null, null, "PartComponent", "GroupComponent", false, null))
                        {
                            foreach (ManagementObject m in members)
                            {
                                string dom = Str(m["Domain"]);
                                string nm = Str(m["Name"]);
                                string cls = m.ClassPath != null ? m.ClassPath.ClassName : "Account";
                                bool isLocal = Eq(dom, _ctx.ShortMachineName);
                                report.LocalAdmins.Add(new LocalAdminMember
                                {
                                    Account = dom.Length > 0 ? (dom + "\\" + nm) : nm,
                                    AccountType = Has(cls, "Group") ? "Group" : "User",
                                    DomainOrScope = isLocal ? "Local Account" : "Domain / External",
                                    Status = (isLocal && !Eq(nm, "Administrator")) ? "WARN" : "PASS"
                                });
                            }
                        }
                    }
                }
            }
            catch { }

            // System Environment Variables & Custom PATH Directories
            string winDir = _ctx.WindowsDir;
            try
            {
                using (var envKey = _ctx.OpenHklmSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"))
                {
                    if (envKey != null)
                    {
                        foreach (string name in envKey.GetValueNames().OrderBy(delegate(string n) { return n; }, StringComparer.OrdinalIgnoreCase))
                        {
                            string val = Str(envKey.GetValue(name));
                            if (Eq(name, "Path"))
                            {
                                foreach (string rawPart in val.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                                {
                                    string p = rawPart.Trim();
                                    if (p.Length > 0 && !p.StartsWith(winDir, StringComparison.OrdinalIgnoreCase) && !p.StartsWith("%SystemRoot%", StringComparison.OrdinalIgnoreCase))
                                        report.EnvironmentVars.Add(new EnvVarItem { Name = "PATH (Custom Dir)", Value = p, Kind = "Custom PATH" });
                                }
                            }
                            else if (!StandardEnvNames.Contains(name))
                            {
                                report.EnvironmentVars.Add(new EnvVarItem { Name = name, Value = val, Kind = "System Variable" });
                            }
                        }
                    }
                }
            }
            catch { }
        }

        // =====================================================================
        // 1B. DAILY HEALTH: 24H EVENT LOGS, ANTIVIRUS / EDR & TIME SYNC (NTP)
        // =====================================================================
        private static void CollectDailyHealthAndAv(ServerReport report)
        {
            report.TimeServiceState = GetServiceState("W32Time");
            report.TimeSyncType = Str(GetRegValue(@"SYSTEM\CurrentControlSet\Services\W32Time\Parameters", "Type"), "Unknown");
            report.NtpServer = Str(GetRegValue(@"SYSTEM\CurrentControlSet\Services\W32Time\Parameters", "NtpServer"), "Not Configured");

            bool hasActiveThirdParty = false;
            bool defenderActive = false;
            bool defenderFound = false;
            int sigAgeDays = -1;
            string activeProductName = "";

            foreach (string[] entry in KnownAvServices)
            {
                string svcName = entry[0];
                string prodName = entry[1];
                if (ServiceExists(svcName))
                {
                    string st = GetServiceState(svcName);
                    bool running = Eq(st, "Running");
                    if (running)
                    {
                        hasActiveThirdParty = true;
                        if (activeProductName.Length == 0) activeProductName = prodName;
                    }
                    report.AvProducts.Add(new AvProductItem
                    {
                        Product = prodName,
                        Component = "Service: " + svcName,
                        State = st,
                        Details = running ? "Agent service active" : "Agent installed but not running",
                        Status = running ? "PASS" : "FAIL"
                    });
                }
            }

            try
            {
                var scope = _ctx.GetScope(@"root\Microsoft\Windows\Defender", false);
                scope.Connect();
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM MSFT_MpComputerStatus")))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        defenderFound = true;
                        bool amSvc = ToBool(SafeWmi(o, "AMServiceEnabled"));
                        bool avOn = ToBool(SafeWmi(o, "AntivirusEnabled"));
                        bool rtpOn = ToBool(SafeWmi(o, "RealTimeProtectionEnabled"));
                        string sigVer = Str(SafeWmi(o, "AntivirusSignatureVersion"), "Unknown");
                        int age = ToInt(SafeWmi(o, "AntivirusSignatureAge"), -1);
                        string mode = Str(SafeWmi(o, "AMRunningMode"));
                        sigAgeDays = age;

                        string stateLabel;
                        string status;
                        if (rtpOn && amSvc)
                        {
                            defenderActive = true;
                            if (activeProductName.Length == 0) activeProductName = "Microsoft Defender";
                            stateLabel = mode.Length > 0 ? ("Active (" + mode + ")") : "Active (Real-Time On)";
                            status = (age > 7) ? "FAIL" : (age > 2 ? "WARN" : "PASS");
                        }
                        else if (hasActiveThirdParty)
                        {
                            stateLabel = mode.Length > 0 ? mode : "Passive / Superseded";
                            status = "INFO";
                        }
                        else
                        {
                            stateLabel = amSvc ? "Real-Time Protection Off" : "Stopped / Disabled";
                            status = "FAIL";
                        }

                        string ageStr = age >= 0 ? (age + "d old") : "Age unknown";
                        report.AvProducts.Add(new AvProductItem
                        {
                            Product = "Microsoft Defender Antivirus",
                            Component = "MSFT_MpComputerStatus",
                            State = stateLabel,
                            Details = "AV=" + avOn + ", RTP=" + rtpOn + ", Sig=" + sigVer + " (" + ageStr + ")",
                            Status = status
                        });
                    }
                }
            }
            catch
            {
                if (ServiceExists("WinDefend"))
                {
                    defenderFound = true;
                    string wdState = GetServiceState("WinDefend");
                    int? rtpDis = GetRegInt(@"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring");
                    bool running = Eq(wdState, "Running") && rtpDis != 1;
                    if (running)
                    {
                        defenderActive = true;
                        if (activeProductName.Length == 0) activeProductName = "Microsoft Defender";
                    }
                    report.AvProducts.Add(new AvProductItem
                    {
                        Product = "Microsoft Defender Antivirus",
                        Component = "Service: WinDefend (Registry Fallback)",
                        State = wdState + (rtpDis == 1 ? " (RTP Disabled)" : ""),
                        Details = "DisableRealtimeMonitoring=" + Fmt(rtpDis),
                        Status = running ? "PASS" : (hasActiveThirdParty ? "INFO" : "FAIL")
                    });
                }
            }

            try
            {
                var scScope = _ctx.GetScope(@"root\SecurityCenter2", false);
                scScope.Connect();
                using (var s = new ManagementObjectSearcher(scScope, new ObjectQuery("SELECT displayName, productState FROM AntiVirusProduct")))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        string dn = Str(SafeWmi(o, "displayName"));
                        if (dn.Length == 0 || Has(dn, "Windows Defender")) continue;
                        int ps = ToInt(SafeWmi(o, "productState"));
                        bool enabled = ((ps >> 12) & 0xF) == 1;
                        bool upToDate = ((ps >> 4) & 0xF) == 0;
                        if (enabled)
                        {
                            hasActiveThirdParty = true;
                            if (activeProductName.Length == 0) activeProductName = dn;
                        }
                        report.AvProducts.Add(new AvProductItem
                        {
                            Product = dn,
                            Component = "SecurityCenter2",
                            State = enabled ? "Enabled" : "Disabled",
                            Details = upToDate ? "Definitions up to date" : "Definitions may be outdated",
                            Status = enabled ? (upToDate ? "PASS" : "WARN") : "WARN"
                        });
                    }
                }
            }
            catch { }

            if (report.AvProducts.Count == 0 && !defenderFound)
            {
                report.AvProducts.Add(new AvProductItem
                {
                    Product = "Antivirus / EDR",
                    Component = "System Scan",
                    State = "Not Detected",
                    Details = "Neither Microsoft Defender nor known enterprise AV/EDR services were detected",
                    Status = "FAIL"
                });
            }

            if (defenderActive || hasActiveThirdParty)
            {
                bool anyFail = report.AvProducts.Any(delegate(AvProductItem x) { return x.Status == "FAIL"; });
                bool anyWarn = report.AvProducts.Any(delegate(AvProductItem x) { return x.Status == "WARN"; });
                report.AvOverallStatus = anyFail ? "FAIL" : (anyWarn ? "WARN" : "PASS");
                report.AvSummary = activeProductName + (sigAgeDays > 7 && defenderActive && !hasActiveThirdParty ? " (Stale Sigs)" : " Active");
            }
            else
            {
                report.AvOverallStatus = "FAIL";
                report.AvSummary = "No Active AV/EDR";
            }

            var grouped = new Dictionary<string, EventLogSummaryItem>(StringComparer.OrdinalIgnoreCase);
            string[] logNames = new string[] { "System", "Application" };
            string xpath = "*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= 86400000]]]";
            const int maxEventsPerLog = 2000;

            EventLogSession evSession = null;
            bool evRemoteErr = false;
            try
            {
                if (_ctx.IsRemote) evSession = new EventLogSession(_ctx.TargetHost);
            }
            catch (Exception ex)
            {
                evRemoteErr = true;
                _ctx.AddNote("Remote Event Log unavailable on " + _ctx.TargetHost + " (" + ex.Message + "). Ensure Remote Event Log Management firewall rules are enabled.");
            }
            try
            {
            for (int i = 0; i < logNames.Length && !evRemoteErr; i++)
            {
                string logName = logNames[i];
                try
                {
                    var query = new EventLogQuery(logName, PathType.LogName, xpath);
                    query.ReverseDirection = true;
                    if (evSession != null) query.Session = evSession;
                    using (var reader = new EventLogReader(query))
                    {
                        int scanned = 0;
                        EventRecord rec;
                        while ((rec = reader.ReadEvent()) != null)
                        {
                            using (rec)
                            {
                                scanned++;
                                if (scanned > maxEventsPerLog)
                                {
                                    report.EventScanCapped = true;
                                    break;
                                }

                                byte lvl = rec.Level.HasValue ? rec.Level.Value : (byte)2;
                                bool isCrit = (lvl == 1);
                                if (isCrit) report.EventCriticalCount24h++;
                                else report.EventErrorCount24h++;

                                string src = Str(rec.ProviderName, "Unknown");
                                int eid = rec.Id;
                                string lvlStr = isCrit ? "Critical" : "Error";
                                string key = logName + "|" + lvlStr + "|" + src + "|" + eid;

                                EventLogSummaryItem existing;
                                if (grouped.TryGetValue(key, out existing))
                                {
                                    existing.Count++;
                                }
                                else
                                {
                                    string ts = rec.TimeCreated.HasValue ? rec.TimeCreated.Value.ToString("yyyy-MM-dd HH:mm:ss") : "-";
                                    string msg = ExtractEventMessage(rec);
                                    grouped[key] = new EventLogSummaryItem
                                    {
                                        LogName = logName,
                                        Level = lvlStr,
                                        EventId = eid,
                                        Source = src,
                                        Count = 1,
                                        LatestTime = ts,
                                        SampleMessage = msg,
                                        Status = isCrit ? "FAIL" : "WARN"
                                    };
                                }
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    if (_ctx.IsRemote && !evRemoteErr)
                    {
                        evRemoteErr = true;
                        _ctx.AddNote("Remote Event Log read failed on " + _ctx.TargetHost + " (" + ex.Message + ").");
                    }
                }
            }
            }
            finally { if (evSession != null) { try { evSession.Dispose(); } catch { } } }

            report.RecentEvents = grouped.Values
                .OrderBy(delegate(EventLogSummaryItem e) { return e.Level == "Critical" ? 0 : 1; })
                .ThenByDescending(delegate(EventLogSummaryItem e) { return e.Count; })
                .ThenByDescending(delegate(EventLogSummaryItem e) { return e.LatestTime; })
                .Take(50)
                .ToList();
        }

        private static string ExtractEventMessage(EventRecord rec)
        {
            string msg = "";
            try { msg = rec.FormatDescription(); }
            catch { msg = ""; }

            if (string.IsNullOrWhiteSpace(msg))
            {
                try
                {
                    if (rec.Properties != null && rec.Properties.Count > 0)
                    {
                        var vals = new List<string>();
                        for (int i = 0; i < rec.Properties.Count && i < 6; i++)
                        {
                            string v = Str(rec.Properties[i].Value);
                            if (v.Length > 0) vals.Add(v);
                        }
                        if (vals.Count > 0) msg = string.Join(" | ", vals.ToArray());
                    }
                }
                catch { }
            }

            if (string.IsNullOrWhiteSpace(msg)) return "(Message description unavailable)";
            msg = msg.Replace("\r", " ").Replace("\n", " ").Trim();
            while (msg.IndexOf("  ", StringComparison.Ordinal) >= 0) msg = msg.Replace("  ", " ");
            return msg.Length > 220 ? (msg.Substring(0, 217) + "...") : msg;
        }

        // =====================================================================
        // 2. VENDOR SERVICES, PORTS->PROCESS, SOFTWARE, FIREWALL & SSL CERTS
        // =====================================================================
        private static void CollectVendorAndApps(ServerReport report)
        {
            string winDir = _ctx.WindowsDir;

            try
            {
                var list = new List<ServiceDetailItem>();
                using (var s = _ctx.QueryWmi("SELECT Name, DisplayName, State, StartMode, StartName, PathName FROM Win32_Service"))
                {
                    foreach (ManagementObject svc in s.Get())
                    {
                        string name = Str(svc["Name"]);
                        string disp = Str(svc["DisplayName"], name);
                        string state = Str(svc["State"], "Unknown");
                        string mode = Str(svc["StartMode"], "Unknown");
                        string runAs = Str(svc["StartName"]);
                        string rawPath = Str(svc["PathName"]);
                        string cleanExe = ExtractExe(rawPath);

                        bool isWinBin = cleanExe.Length == 0 ||
                            cleanExe.StartsWith(winDir, StringComparison.OrdinalIgnoreCase) ||
                            Has(cleanExe, @"\Windows\System32\") ||
                            Has(cleanExe, @"\Windows\SysWOW64\") ||
                            Has(cleanExe, @"\Windows Defender\");

                        bool isCustomAcc = !StandardServiceAccounts.Contains(runAs) && !runAs.StartsWith("NT SERVICE\\", StringComparison.OrdinalIgnoreCase);
                        bool isStoppedAuto = Eq(mode, "Auto") && !Eq(state, "Running") && !IdleAutoStopWhitelist.Contains(name);

                        if (!isWinBin || isCustomAcc || isStoppedAuto)
                        {
                            string cat = !isWinBin ? "Vendor / 3rd-Party" : (isCustomAcc ? "Custom Service Account" : "Stopped Auto (OS)");
                            string st = isStoppedAuto ? (!isWinBin ? "FAIL" : "WARN") : (!Eq(state, "Running") ? "INFO" : "PASS");
                            list.Add(new ServiceDetailItem { ServiceName = name, DisplayName = disp, Category = cat, State = state, StartMode = mode, RunAs = runAs.Length == 0 ? "LocalSystem" : runAs, BinaryPath = rawPath, Status = st });
                        }
                    }
                }
                report.VendorAndAlertServices = list
                    .OrderBy(delegate(ServiceDetailItem x) { return x.Status == "FAIL" ? 0 : x.Status == "WARN" ? 1 : x.Category.StartsWith("Vendor") ? 2 : 3; })
                    .ThenBy(delegate(ServiceDetailItem x) { return x.DisplayName; })
                    .ToList();
            }
            catch { }

            var procMap = BuildProcessMap();
            var ports = new List<ListeningPortItem>();
            var seenPorts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            if (_ctx.IsRemote)
            {
                CollectRemoteListeningPorts(ports, seenPorts, procMap, winDir);
            }
            else
            {
            int tcpSize = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref tcpSize, true, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
            if (tcpSize > 0)
            {
                IntPtr buf = Marshal.AllocHGlobal(tcpSize);
                try
                {
                    if (GetExtendedTcpTable(buf, ref tcpSize, true, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) == 0)
                    {
                        int count = Marshal.ReadInt32(buf);
                        IntPtr ptr = IntPtr.Add(buf, 4);
                        int rowSz = Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));
                        for (int i = 0; i < count; i++)
                        {
                            var row = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(ptr, typeof(MIB_TCPROW_OWNER_PID));
                            ptr = IntPtr.Add(ptr, rowSz);
                            int port = (int)(((row.localPort & 0xFF) << 8) | ((row.localPort >> 8) & 0xFF));
                            int pid = (int)row.owningPid;
                            string ip = new IPAddress((long)row.localAddr).ToString();
                            ProcInfo pi = LookupProc(pid, procMap);
                            bool isVendor = IsVendorExe(pi.Path, winDir, pid);
                            if (port >= 49152 && !isVendor) continue;
                            string key = "TCP:" + ip + ":" + port + ":" + pid;
                            if (!seenPorts.Add(key)) continue;
                            ports.Add(new ListeningPortItem { Protocol = "TCP", LocalAddress = ip, Port = port, Pid = pid, ProcessName = pi.Name, ExecutablePath = pi.Path.Length == 0 ? "(System / Protected)" : pi.Path, IsVendorProcess = isVendor, Status = "INFO" });
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(buf); }
            }

            int udpSize = 0;
            GetExtendedUdpTable(IntPtr.Zero, ref udpSize, true, AF_INET, UDP_TABLE_OWNER_PID, 0);
            if (udpSize > 0)
            {
                IntPtr buf = Marshal.AllocHGlobal(udpSize);
                try
                {
                    if (GetExtendedUdpTable(buf, ref udpSize, true, AF_INET, UDP_TABLE_OWNER_PID, 0) == 0)
                    {
                        int count = Marshal.ReadInt32(buf);
                        IntPtr ptr = IntPtr.Add(buf, 4);
                        int rowSz = Marshal.SizeOf(typeof(MIB_UDPROW_OWNER_PID));
                        for (int i = 0; i < count; i++)
                        {
                            var row = (MIB_UDPROW_OWNER_PID)Marshal.PtrToStructure(ptr, typeof(MIB_UDPROW_OWNER_PID));
                            ptr = IntPtr.Add(ptr, rowSz);
                            int port = (int)(((row.localPort & 0xFF) << 8) | ((row.localPort >> 8) & 0xFF));
                            int pid = (int)row.owningPid;
                            string ip = new IPAddress((long)row.localAddr).ToString();
                            ProcInfo pi = LookupProc(pid, procMap);
                            bool isVendor = IsVendorExe(pi.Path, winDir, pid);
                            if (!isVendor && port > 10000) continue;
                            string key = "UDP:" + ip + ":" + port + ":" + pid;
                            if (!seenPorts.Add(key)) continue;
                            ports.Add(new ListeningPortItem { Protocol = "UDP", LocalAddress = ip, Port = port, Pid = pid, ProcessName = pi.Name, ExecutablePath = pi.Path.Length == 0 ? "(System / Protected)" : pi.Path, IsVendorProcess = isVendor, Status = "INFO" });
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            }
            report.ListeningPorts = ports
                .OrderByDescending(delegate(ListeningPortItem p) { return p.IsVendorProcess; })
                .ThenBy(delegate(ListeningPortItem p) { return p.Protocol; })
                .ThenBy(delegate(ListeningPortItem p) { return p.Port; })
                .ToList();

            var seenApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var apps = new List<InstalledSoftwareItem>();
            string[] regPaths = new string[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" };
            string[] archLabels = new string[] { "64-bit", "32-bit" };
            for (int r = 0; r < regPaths.Length; r++)
            {
                try
                {
                    using (var unKey = _ctx.OpenHklmSubKey(regPaths[r]))
                    {
                        if (unKey == null) continue;
                        foreach (string sub in unKey.GetSubKeyNames())
                        {
                            try
                            {
                                using (var ak = unKey.OpenSubKey(sub))
                                {
                                    if (ak == null) continue;
                                    string dn = Str(ak.GetValue("DisplayName"));
                                    if (dn.Length == 0) continue;
                                    if (ToInt(ak.GetValue("SystemComponent")) == 1) continue;
                                    if (Str(ak.GetValue("ParentKeyName")).Length > 0) continue;
                                    string rel = Str(ak.GetValue("ReleaseType"));
                                    if (Has(rel, "Update") || Has(rel, "Hotfix")) continue;

                                    string ver = Str(ak.GetValue("DisplayVersion"));
                                    string pub = Str(ak.GetValue("Publisher"), "Unknown");
                                    string dt = Str(ak.GetValue("InstallDate"));
                                    string loc = Str(ak.GetValue("InstallLocation"));
                                    if (!seenApps.Add(dn + "|" + ver)) continue;
                                    int tmp;
                                    if (dt.Length == 8 && int.TryParse(dt, out tmp))
                                        dt = dt.Substring(0, 4) + "-" + dt.Substring(4, 2) + "-" + dt.Substring(6, 2);

                                    apps.Add(new InstalledSoftwareItem { Name = dn, Version = ver, Publisher = pub, InstallDate = dt, InstallLocation = loc, Architecture = archLabels[r], IsThirdParty = !Has(pub, "Microsoft") });
                                }
                            }
                            catch { }
                        }
                    }
                }
                catch { }
            }
            report.InstalledSoftware = apps
                .OrderByDescending(delegate(InstalledSoftwareItem a) { return a.IsThirdParty; })
                .ThenBy(delegate(InstalledSoftwareItem a) { return a.Name; }, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var fwRules = new List<FirewallRuleItem>();
            try
            {
                using (var fk = _ctx.OpenHklmSubKey(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"))
                {
                    if (fk != null)
                    {
                        foreach (string vn in fk.GetValueNames())
                        {
                            string raw = Str(fk.GetValue(vn));
                            if (raw.Length == 0) continue;
                            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                            foreach (string tok in raw.Split(new char[] { '|' }, StringSplitOptions.RemoveEmptyEntries))
                            {
                                int eq = tok.IndexOf('=');
                                if (eq > 0)
                                {
                                    string k = tok.Substring(0, eq);
                                    string v = tok.Substring(eq + 1);
                                    string ex;
                                    fields[k] = fields.TryGetValue(k, out ex) ? (ex + ", " + v) : v;
                                }
                            }
                            string active, dir;
                            if (!fields.TryGetValue("Active", out active) || !Eq(active, "TRUE")) continue;
                            if (!fields.TryGetValue("Dir", out dir) || !Eq(dir, "In")) continue;
                            string nm = fields.ContainsKey("Name") ? fields["Name"] : vn;
                            string emb = fields.ContainsKey("EmbedCtxt") ? fields["EmbedCtxt"] : "";
                            if (nm.StartsWith("@") || emb.StartsWith("@")) continue;

                            string pc = fields.ContainsKey("Protocol") ? fields["Protocol"] : "Any";
                            string proto = pc == "6" ? "TCP" : pc == "17" ? "UDP" : pc == "1" ? "ICMPv4" : pc == "58" ? "ICMPv6" : pc;
                            string act = fields.ContainsKey("Action") ? fields["Action"] : "Allow";
                            string lp = fields.ContainsKey("LPort") ? fields["LPort"] : "Any";
                            string app = fields.ContainsKey("App") ? fields["App"] : "Any";
                            string prof = fields.ContainsKey("Profile") ? fields["Profile"] : "All";
                            bool wide = Eq(act, "Allow") && Eq(lp, "Any") && Eq(app, "Any");

                            fwRules.Add(new FirewallRuleItem { Name = nm, Action = act, Protocol = proto, LocalPorts = lp, Program = app, Profiles = prof, Status = wide ? "WARN" : "INFO" });
                        }
                    }
                }
            }
            catch { }
            report.CustomFirewallRules = fwRules.OrderBy(delegate(FirewallRuleItem r) { return r.Status == "WARN" ? 0 : 1; }).ThenBy(delegate(FirewallRuleItem r) { return r.Name; }).ToList();

            try
            {
                var store = OpenMachineMyStore();
                store.Open(OpenFlags.ReadOnly);
                try
                {
                    var certs = new List<CertificateItem>();
                    foreach (X509Certificate2 c in store.Certificates)
                    {
                        int days = (int)Math.Floor((c.NotAfter - DateTime.Now).TotalDays);
                        string st = days < 0 ? "FAIL" : (days <= 30 ? "WARN" : "PASS");
                        string th = c.Thumbprint ?? "";
                        certs.Add(new CertificateItem
                        {
                            Subject = c.GetNameInfo(X509NameType.SimpleName, false) ?? c.Subject,
                            FriendlyName = string.IsNullOrWhiteSpace(c.FriendlyName) ? "-" : c.FriendlyName,
                            Issuer = c.GetNameInfo(X509NameType.SimpleName, true) ?? c.Issuer,
                            ExpiresOn = c.NotAfter.ToString("yyyy-MM-dd"),
                            DaysRemaining = days,
                            ThumbprintShort = th.Length > 12 ? (th.Substring(0, 12) + "...") : th,
                            Status = st
                        });
                    }
                    report.Certificates = certs.OrderBy(delegate(CertificateItem x) { return x.DaysRemaining; }).ToList();
                }
                finally { store.Close(); }
            }
            catch { }
        }

        // =====================================================================
        // 3. ROLES, FEATURES & DATABASE AUTO-DETECTION
        // =====================================================================
        private static HashSet<string> DetectFeatures(ServerReport report)
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (var s = _ctx.QueryWmi("SELECT ID, ParentID, Name FROM Win32_ServerFeature"))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        string name = Str(o["Name"]);
                        int id = ToInt(o["ID"], -1);
                        int pid = ToInt(o["ParentID"]);
                        if (name.Length > 0)
                        {
                            report.InstalledFeatures.Add(new InstalledFeatureItem { Id = id, ParentId = pid, Name = name });
                            set.Add(name);
                        }
                        if (id == 2) set.Add("Web-Server");
                        else if (id == 6) set.Add("FS-FileServer");
                        else if (id == 8) set.Add("AD-Certificate");
                        else if (id == 10) set.Add("AD-Domain-Services");
                        else if (id == 11) set.Add("DHCP");
                        else if (id == 12) set.Add("DNS");
                        else if (id == 16) set.Add("Print-Services");
                        else if (id == 18) set.Add("Remote-Desktop-Services");
                        else if (id == 20) set.Add("Hyper-V");
                        else if (id == 33) set.Add("Failover-Clustering");
                        else if (id == 411) set.Add("UpdateServices");
                        else if (id == 432) set.Add("FS-DFS-Namespace");
                        else if (id == 433) set.Add("FS-DFS-Replication");
                        else if (id == 487) set.Add("FS-SMB1");
                    }
                }
                report.InstalledFeatures = report.InstalledFeatures.OrderBy(delegate(InstalledFeatureItem f) { return f.ParentId; }).ThenBy(delegate(InstalledFeatureItem f) { return f.Name; }).ToList();
            }
            catch { }

            if (ServiceExists("NTDS")) set.Add("AD-Domain-Services");
            if (ServiceExists("DNS")) set.Add("DNS");
            if (ServiceExists("DHCPServer")) set.Add("DHCP");
            if (ServiceExists("vmms")) set.Add("Hyper-V");
            if (ServiceExists("ClusSvc")) set.Add("Failover-Clustering");
            if (ServiceExists("CertSvc")) set.Add("AD-Certificate");
            if (ServiceExists("WsusService")) set.Add("UpdateServices");
            if (ServiceExists("SNMP")) set.Add("SNMP-Service");
            if (ServiceExists("TSSdis") || KeyExists(@"SYSTEM\CurrentControlSet\Control\Terminal Server\RCM\Licensing Core")) set.Add("Remote-Desktop-Services");

            return set;
        }

        private static void CollectRoleModules(ServerReport report, HashSet<string> features)
        {
            if (features.Contains("AD-Domain-Services")) report.RoleModules.Add(CollectAd());
            if (features.Contains("DNS") || features.Contains("DHCP")) report.RoleModules.Add(CollectDnsDhcp(features));
            if (features.Contains("FS-FileServer") || features.Contains("FS-DFS-Namespace") || features.Contains("FS-DFS-Replication")) report.RoleModules.Add(CollectFileDfs(report));
            if (features.Contains("Web-Server") || (!_ctx.IsRemote && File.Exists(GetIisConfigPath()))) report.RoleModules.Add(CollectIis());
            if (features.Contains("Hyper-V")) report.RoleModules.Add(CollectHyperV());
            if (features.Contains("Failover-Clustering")) report.RoleModules.Add(CollectCluster());

            RoleModuleReport dbMod = TryCollectDatabases();
            if (dbMod != null) report.RoleModules.Add(dbMod);

            if (features.Contains("Remote-Desktop-Services")) report.RoleModules.Add(CollectRds());
            if (features.Contains("AD-Certificate")) report.RoleModules.Add(CollectAdCs());
            if (features.Contains("UpdateServices") || features.Contains("Print-Services") || features.Contains("SNMP-Service")) report.RoleModules.Add(CollectInfra(features));
        }

        private static RoleModuleReport CollectAd()
        {
            var mod = new RoleModuleReport { RoleName = "Active Directory Domain Services (Auto-Detected)", TableTitle = "Core AD Services Health", Columns = new List<string> { "Service", "Start Type", "State", "Status" } };
            try
            {
                using (var dc = DomainController.GetDomainController(new DirectoryContext(DirectoryContextType.DirectoryServer, _ctx.IsRemote ? _ctx.TargetHost : Environment.MachineName)))
                {
                    var roles = dc.Roles.Cast<ActiveDirectoryRole>().Select(delegate(ActiveDirectoryRole r) { return r.ToString(); }).ToList();
                    mod.Summary["Domain / Forest"] = dc.Domain.Name + " / " + dc.Forest.Name;
                    mod.Summary["Domain / Forest Mode"] = dc.Domain.DomainMode + " / " + dc.Forest.ForestMode;
                    mod.Summary["AD Site"] = dc.SiteName;
                    mod.Summary["Global Catalog"] = dc.IsGlobalCatalog() ? "Yes" : "No";
                    mod.Summary["Local FSMO Roles"] = roles.Count > 0 ? string.Join(", ", roles) : "None";
                }
            }
            catch (Exception ex) { mod.Summary["AD Query Note"] = ex.Message; mod.Status = "WARN"; }

            foreach (string svc in new string[] { "NTDS", "DNS", "DFSR", "ADWS", "Kdc", "Netlogon" })
            {
                string st = GetServiceState(svc);
                bool ok = st == "Running";
                if (!ok) mod.Status = "WARN";
                mod.Rows.Add(new List<string> { svc, "Auto", st, ok ? "PASS" : "WARN" });
            }
            return mod;
        }

        private static RoleModuleReport CollectDnsDhcp(HashSet<string> features)
        {
            var mod = new RoleModuleReport { RoleName = "DNS & DHCP Infrastructure (Auto-Detected)", TableTitle = "Configured DNS Zones & DHCP Scopes", Columns = new List<string> { "Service", "Zone / Scope", "Detail", "Status" } };
            if (features.Contains("DNS"))
            {
                string st = GetServiceState("DNS");
                mod.Summary["DNS Service"] = st;
                if (st != "Running") mod.Status = "FAIL";
                int zc = 0;
                foreach (string rp in new string[] { @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\DNS Server\Zones", @"SYSTEM\CurrentControlSet\Services\DNS\Zones" })
                {
                    try
                    {
                        using (var zk = _ctx.OpenHklmSubKey(rp))
                        {
                            if (zk == null) continue;
                            foreach (string zn in zk.GetSubKeyNames())
                            {
                                zc++;
                                using (var sub = zk.OpenSubKey(zn))
                                {
                                    int dsi = sub != null ? ToInt(sub.GetValue("DsIntegrated")) : 0;
                                    mod.Rows.Add(new List<string> { "DNS Zone", zn, dsi == 1 ? "AD-Integrated" : "File / Secondary", "PASS" });
                                }
                            }
                            if (zc > 0) break;
                        }
                    }
                    catch { }
                }
                mod.Summary["DNS Zones"] = zc + " zone(s)";
            }
            if (features.Contains("DHCP"))
            {
                string st = GetServiceState("DHCPServer");
                mod.Summary["DHCP Service"] = st;
                if (st != "Running") mod.Status = "WARN";
                int sc = 0;
                try
                {
                    using (var sk = _ctx.OpenHklmSubKey(@"SYSTEM\CurrentControlSet\Services\DHCPServer\Configuration\Subnets"))
                    {
                        if (sk != null)
                        {
                            foreach (string sn in sk.GetSubKeyNames())
                            {
                                sc++;
                                using (var sub = sk.OpenSubKey(sn))
                                {
                                    string nm = sub != null ? Str(sub.GetValue("SubnetName"), "Scope") : "Scope";
                                    mod.Rows.Add(new List<string> { "DHCP Scope", sn, nm, "PASS" });
                                }
                            }
                        }
                    }
                }
                catch { }
                mod.Summary["DHCP Scopes"] = sc + " subnet(s)";
            }
            return mod;
        }

        private static RoleModuleReport CollectFileDfs(ServerReport report)
        {
            var mod = new RoleModuleReport { RoleName = "File Server & DFS (Auto-Detected)", TableTitle = "DFS Namespaces & Custom SMB Shares", Columns = new List<string> { "Type", "Name / Root", "Path / Detail", "Status" } };
            var roots = new List<string>();
            foreach (string sp in new string[] { @"SOFTWARE\Microsoft\Dfs\Roots\DomainV2", @"SOFTWARE\Microsoft\Dfs\Roots\Standalone" })
            {
                try
                {
                    using (var k = _ctx.OpenHklmSubKey(sp))
                    {
                        if (k == null) continue;
                        foreach (string r in k.GetSubKeyNames())
                        {
                            roots.Add(r);
                            mod.Rows.Add(new List<string> { "DFS Root", r, sp.EndsWith("DomainV2") ? "Domain-Based v2" : "Standalone", "PASS" });
                        }
                    }
                }
                catch { }
            }
            foreach (SmbShareItem sh in report.Shares) mod.Rows.Add(new List<string> { "SMB Share", sh.Name, sh.Path, "PASS" });
            mod.Summary["Custom SMB Shares"] = report.Shares.Count + " share(s)";
            mod.Summary["DFS Namespace Roots"] = roots.Count > 0 ? string.Join(", ", roots) : "None configured";
            mod.Summary["DFS-R Service"] = GetServiceState("DFSR");
            return mod;
        }

        private static RoleModuleReport CollectIis()
        {
            var mod = new RoleModuleReport { RoleName = "IIS Web Server (Auto-Detected)", TableTitle = "IIS Sites, Bindings & SSL Expiry", Columns = new List<string> { "Site Name", "Binding", "Physical Path", "SSL Expires", "Status" } };
            string cfg = GetIisConfigPath();
            bool iisExists = false;
            try { iisExists = File.Exists(cfg); } catch { iisExists = false; }
            if (!iisExists) { mod.Summary["Status"] = _ctx.IsRemote ? "applicationHost.config not accessible via ADMIN$" : "applicationHost.config not found"; return mod; }

            var certs = new List<DateTime>();
            try
            {
                var st = OpenMachineMyStore();
                st.Open(OpenFlags.ReadOnly);
                foreach (X509Certificate2 c in st.Certificates) if (c.NotAfter >= DateTime.Now) certs.Add(c.NotAfter);
                st.Close();
            }
            catch { }

            int sites = 0, expSoon = 0;
            try
            {
                XDocument doc = XDocument.Load(cfg);
                foreach (XElement site in doc.Descendants("site"))
                {
                    sites++;
                    string sName = site.Attribute("name") != null ? site.Attribute("name").Value : "Site";
                    XElement vd = site.Descendants("virtualDirectory").FirstOrDefault();
                    string phys = (vd != null && vd.Attribute("physicalPath") != null) ? vd.Attribute("physicalPath").Value : "";
                    foreach (XElement b in site.Descendants("binding"))
                    {
                        string pr = b.Attribute("protocol") != null ? b.Attribute("protocol").Value : "http";
                        string bi = b.Attribute("bindingInformation") != null ? b.Attribute("bindingInformation").Value : "";
                        string ssl = Eq(pr, "https") ? "HTTPS Configured" : "No SSL";
                        string st = "PASS";
                        if (Eq(pr, "https") && certs.Count > 0)
                        {
                            DateTime soonest = certs.OrderBy(delegate(DateTime d) { return d; }).First();
                            int days = (int)(soonest - DateTime.Now).TotalDays;
                            ssl = soonest.ToString("yyyy-MM-dd") + " (" + days + "d)";
                            if (days <= 30) { st = "WARN"; expSoon++; }
                        }
                        mod.Rows.Add(new List<string> { sName, pr + "://" + bi, phys, ssl, st });
                    }
                }
            }
            catch (Exception ex) { mod.Summary["Parse Error"] = ex.Message; mod.Status = "WARN"; }
            mod.Summary["W3SVC Service"] = GetServiceState("W3SVC");
            mod.Summary["Websites Found"] = sites + " site(s)";
            if (expSoon > 0) mod.Status = "WARN";
            return mod;
        }

        private static RoleModuleReport CollectHyperV()
        {
            var mod = new RoleModuleReport { RoleName = "Hyper-V Host & VMs (Auto-Detected)", TableTitle = "Virtual Machines", Columns = new List<string> { "VM Name", "State", "Health", "Uptime", "Status" } };
            int total = 0, running = 0, bad = 0;
            var sws = new List<string>();
            try
            {
                var scope = _ctx.GetScope(@"root\virtualization\v2", false);
                scope.Connect();
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT ElementName FROM Msvm_VirtualEthernetSwitch")))
                    foreach (ManagementObject o in s.Get()) if (Str(o["ElementName"]).Length > 0) sws.Add(Str(o["ElementName"]));

                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT ElementName, EnabledState, HealthState, OnTimeInMilliseconds FROM Msvm_ComputerSystem WHERE Caption = 'Virtual Machine'")))
                {
                    foreach (ManagementObject vm in s.Get())
                    {
                        total++;
                        string nm = Str(vm["ElementName"], "VM");
                        int es = ToInt(vm["EnabledState"]);
                        int hs = ToInt(vm["HealthState"], 5);
                        double ms = ToDouble(vm["OnTimeInMilliseconds"]);
                        string stStr = es == 2 ? "Running" : es == 3 ? "Off" : es == 6 ? "Saved" : es == 9 ? "Paused" : ("State " + es);
                        if (es == 2) running++;
                        string up = ms > 0 ? ((int)TimeSpan.FromMilliseconds(ms).TotalDays + "d " + TimeSpan.FromMilliseconds(ms).Hours + "h") : "-";
                        string rowSt = (hs != 5 || es == 32768) ? "FAIL" : (es == 9 ? "WARN" : "PASS");
                        if (rowSt == "FAIL") bad++;
                        mod.Rows.Add(new List<string> { nm, stStr, hs == 5 ? "OK" : ("Code " + hs), up, rowSt });
                    }
                }
            }
            catch (Exception ex) { mod.Summary["Hyper-V WMI"] = ex.Message; mod.Status = "WARN"; }
            mod.Summary["Total / Running VMs"] = total + " (" + running + " running)";
            mod.Summary["Virtual Switches"] = sws.Count > 0 ? string.Join(", ", sws) : "None";
            if (bad > 0) mod.Status = "FAIL";
            return mod;
        }

        private static RoleModuleReport CollectCluster()
        {
            var mod = new RoleModuleReport { RoleName = "Windows Failover Clustering (Auto-Detected)", TableTitle = "Cluster Nodes & Roles", Columns = new List<string> { "Type", "Name", "Owner / Detail", "State", "Status" } };
            string cName = "Unknown";
            int up = 0, tot = 0, fails = 0, warns = 0;
            try
            {
                var scope = _ctx.GetScope(@"root\MSCluster", true);
                scope.Connect();
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Name FROM MSCluster_Cluster")))
                    foreach (ManagementObject c in s.Get()) cName = Str(c["Name"], cName);
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Name, State FROM MSCluster_Node")))
                {
                    foreach (ManagementObject n in s.Get())
                    {
                        tot++;
                        int st = ToInt(n["State"], -1);
                        string stStr = st == 0 ? "Up" : st == 1 ? "Down" : st == 2 ? "Paused" : ("State " + st);
                        string rs = st == 0 ? "PASS" : (st == 2 ? "WARN" : "FAIL");
                        if (st == 0) up++; else if (rs == "FAIL") fails++; else warns++;
                        mod.Rows.Add(new List<string> { "Node", Str(n["Name"]), "Cluster Member", stStr, rs });
                    }
                }
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Name, OwnerNode, State FROM MSCluster_ResourceGroup")))
                {
                    foreach (ManagementObject g in s.Get())
                    {
                        int st = ToInt(g["State"], -1);
                        string stStr = st == 0 ? "Online" : st == 1 ? "Offline" : st == 2 ? "Failed" : "Partial/Pending";
                        string rs = st == 0 ? "PASS" : (st == 2 ? "FAIL" : "WARN");
                        if (rs == "FAIL") fails++; else if (rs == "WARN") warns++;
                        mod.Rows.Add(new List<string> { "Role/Group", Str(g["Name"]), "Owner: " + Str(g["OwnerNode"]), stStr, rs });
                    }
                }
            }
            catch (Exception ex) { mod.Summary["Cluster WMI"] = ex.Message; mod.Status = "WARN"; }
            mod.Summary["Cluster Name"] = cName;
            mod.Summary["Nodes Online"] = up + " / " + tot;
            mod.Status = fails > 0 ? "FAIL" : (warns > 0 ? "WARN" : "PASS");
            return mod;
        }

        private static RoleModuleReport TryCollectDatabases()
        {
            var rows = new List<List<string>>();
            int sqlCount = 0, otherCount = 0, stopped = 0;
            try
            {
                using (var sk = _ctx.OpenHklmSubKey(@"SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL"))
                {
                    if (sk != null)
                    {
                        foreach (string inst in sk.GetValueNames())
                        {
                            sqlCount++;
                            string instId = Str(sk.GetValue(inst));
                            string ed = "SQL Server", ver = "";
                            try
                            {
                                using (var setup = _ctx.OpenHklmSubKey(@"SOFTWARE\Microsoft\Microsoft SQL Server\" + instId + @"\Setup"))
                                {
                                    if (setup != null) { ed = Str(setup.GetValue("Edition"), ed); ver = Str(setup.GetValue("Version")); }
                                }
                            }
                            catch { }
                            string svc = Eq(inst, "MSSQLSERVER") ? "MSSQLSERVER" : ("MSSQL$" + inst);
                            string st = GetServiceState(svc);
                            if (st != "Running") stopped++;
                            rows.Add(new List<string> { "SQL Server", inst, (ed + " " + ver).Trim(), st, st == "Running" ? "PASS" : "WARN" });
                        }
                    }
                }
            }
            catch { }

            try
            {
                using (var s = _ctx.QueryWmi("SELECT Name, DisplayName, State, PathName FROM Win32_Service"))
                {
                    foreach (ManagementObject svc in s.Get())
                    {
                        string nm = Str(svc["Name"]);
                        string dp = Str(svc["DisplayName"]);
                        string pt = Str(svc["PathName"]);
                        string st = Str(svc["State"], "Unknown");
                        string eng = null;
                        if (Has(nm, "postgres") || Has(pt, "postgres")) eng = "PostgreSQL";
                        else if (Has(nm, "mysql") || Has(pt, "mysqld")) eng = "MySQL";
                        else if (Has(nm, "mariadb") || Has(pt, "mariadbd")) eng = "MariaDB";
                        else if (nm.StartsWith("OracleService", StringComparison.OrdinalIgnoreCase)) eng = "Oracle DB";
                        else if (Has(nm, "mongodb") || Has(pt, "mongod.exe")) eng = "MongoDB";

                        if (eng != null)
                        {
                            otherCount++;
                            bool run = Eq(st, "Running");
                            if (!run) stopped++;
                            rows.Add(new List<string> { eng, nm, dp, st, run ? "PASS" : "INFO" });
                        }
                    }
                }
            }
            catch { }

            if (rows.Count == 0) return null;
            var mod = new RoleModuleReport { RoleName = "Database Engines (Auto-Detected)", Status = stopped > 0 ? "WARN" : "PASS", TableTitle = "Detected SQL & Vendor Database Instances", Columns = new List<string> { "Engine", "Instance / Service", "Detail", "State", "Status" }, Rows = rows };
            mod.Summary["MSSQL Instances"] = sqlCount.ToString();
            mod.Summary["Vendor / Bundled DBs"] = otherCount.ToString();
            return mod;
        }

        private static RoleModuleReport CollectRds()
        {
            var mod = new RoleModuleReport { RoleName = "Remote Desktop Services / RDS (Auto-Detected)", TableTitle = "RDS Role Services", Columns = new List<string> { "Service", "State", "Status" } };
            int port = GetRegInt(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "PortNumber") ?? 3389;
            mod.Summary["RDP Listening Port"] = port.ToString();
            foreach (string s in new string[] { "TermService", "SessionEnv", "UmRdpService", "TSSdis", "TermServLicensing", "TSGateway" })
                if (ServiceExists(s)) { string st = GetServiceState(s); mod.Rows.Add(new List<string> { s, st, st == "Running" ? "PASS" : "INFO" }); }
            return mod;
        }

        private static RoleModuleReport CollectAdCs()
        {
            var mod = new RoleModuleReport { RoleName = "AD Certificate Services / PKI CA (Auto-Detected)", TableTitle = "Certification Authority", Columns = new List<string> { "CA Name", "CertSvc State", "Status" } };
            string st = GetServiceState("CertSvc");
            if (st != "Running") mod.Status = "FAIL";
            string ca = Str(GetRegValue(@"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration", "Active"), "CA");
            mod.Summary["Active CA"] = ca;
            mod.Rows.Add(new List<string> { ca, st, st == "Running" ? "PASS" : "FAIL" });
            return mod;
        }

        private static RoleModuleReport CollectInfra(HashSet<string> features)
        {
            var mod = new RoleModuleReport { RoleName = "Infrastructure Services - WSUS / Print / SNMP", TableTitle = "Components", Columns = new List<string> { "Component", "Item", "Detail", "Status" } };
            if (features.Contains("UpdateServices")) { string st = GetServiceState("WsusService"); mod.Rows.Add(new List<string> { "WSUS", "WsusService", st, st == "Running" ? "PASS" : "WARN" }); }
            if (features.Contains("Print-Services"))
            {
                try
                {
                    using (var s = _ctx.QueryWmi("SELECT ShareName, PortName FROM Win32_Printer WHERE Shared = TRUE"))
                        foreach (ManagementObject p in s.Get()) mod.Rows.Add(new List<string> { "Shared Printer", Str(p["ShareName"]), "Port: " + Str(p["PortName"]), "PASS" });
                }
                catch { }
            }
            if (features.Contains("SNMP-Service")) mod.Rows.Add(new List<string> { "SNMP", "SNMP Service", GetServiceState("SNMP"), "INFO" });
            return mod;
        }

        // =====================================================================
        // 4. SECURITY HARDENING BASELINE & REGISTRY
        // =====================================================================
        private static void CollectSecurityAndRegistry(ServerReport report, HashSet<string> features)
        {
            if (_ctx.IsRemote && !_ctx.HklmAvailable)
            {
                report.Registry.Add(new RegistryItem { Setting = "Remote Registry Access", Value = "Unavailable (enable RemoteRegistry service & TCP 445)", Status = "INFO" });
                AddH(report.Hardening, "Remote", "Remote Registry Access", "Unavailable", "Enable RemoteRegistry & TCP 445 for full hardening baseline", "INFO");
                return;
            }

            var reasons = new List<string>();
            if (KeyExists(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")) reasons.Add("CBS");
            if (KeyExists(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")) reasons.Add("Windows Update");
            if (GetRegValue(@"SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations") != null) reasons.Add("Pending File Rename");
            report.PendingReboot = reasons.Count > 0;
            report.PendingRebootReason = reasons.Count > 0 ? string.Join(", ", reasons.ToArray()) : "None";

            int? rdpDis = GetRegInt(@"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections");
            string wsus = Str(GetRegValue(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "WUServer"), "Not Configured");

            report.Registry.Add(new RegistryItem { Setting = "Pending Reboot", Value = report.PendingReboot ? ("True (" + report.PendingRebootReason + ")") : "False", Status = report.PendingReboot ? "WARN" : "PASS" });
            report.Registry.Add(new RegistryItem { Setting = "RDP Disabled (0=On, 1=Off)", Value = Fmt(rdpDis), Status = "PASS" });
            report.Registry.Add(new RegistryItem { Setting = "WSUS Server", Value = wsus, Status = "PASS" });

            try
            {
                using (var rk = _ctx.OpenHklmSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"))
                {
                    if (rk != null)
                    {
                        string[] names = rk.GetValueNames();
                        if (names.Length == 0) report.Registry.Add(new RegistryItem { Setting = "HKLM Run Startup Items", Value = "0 entries", Status = "PASS" });
                        else foreach (string n in names) report.Registry.Add(new RegistryItem { Setting = "Startup (HKLM\\Run): " + n, Value = Str(rk.GetValue(n)), Status = "PASS" });
                    }
                }
            }
            catch { }

            var c = report.Hardening;
            bool smb1Feat = features.Contains("FS-SMB1");
            int? smb1Reg = GetRegInt(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1");
            AddH(c, "SMB", "SMBv1 Disabled", "Feature:" + smb1Feat + " / Reg:" + Fmt(smb1Reg), "Removed or 0", (!smb1Feat || smb1Reg == 0) ? "PASS" : "FAIL");

            int? srvSign = GetRegInt(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "RequireSecuritySignature");
            AddH(c, "SMB", "SMB Server Signing Required", Fmt(srvSign), "1 (Required)", srvSign == 1 ? "PASS" : "FAIL");

            int? cliSign = GetRegInt(@"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters", "RequireSecuritySignature");
            AddH(c, "SMB", "SMB Client Signing Required", Fmt(cliSign), "1 (Required)", cliSign == 1 ? "PASS" : "WARN");

            int? ntlm = GetRegInt(@"SYSTEM\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel");
            AddH(c, "Auth", "NTLMv2 Only (LmCompatibilityLevel)", Fmt(ntlm), "5 (Refuse LM & NTLM)", ntlm == 5 ? "PASS" : (ntlm >= 3 ? "WARN" : "FAIL"));

            int? wdig = GetRegInt(@"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential");
            AddH(c, "Auth", "WDigest Cleartext Disabled", Fmt(wdig), "0 (Disabled)", wdig == 0 ? "PASS" : "WARN");

            int? ppl = GetRegInt(@"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL");
            AddH(c, "Auth", "LSA Protection (RunAsPPL)", Fmt(ppl), "1 or 2 (Enabled)", (ppl == 1 || ppl == 2) ? "PASS" : "WARN");

            int? tls10 = GetRegInt(@"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server", "Enabled");
            AddH(c, "TLS", "TLS 1.0 Server Disabled", Fmt(tls10), "0 (Disabled)", tls10 == 0 ? "PASS" : "FAIL");

            int? tls11 = GetRegInt(@"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server", "Enabled");
            AddH(c, "TLS", "TLS 1.1 Server Disabled", Fmt(tls11), "0 (Disabled)", tls11 == 0 ? "PASS" : "FAIL");

            int? tls12 = GetRegInt(@"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Server", "Enabled");
            AddH(c, "TLS", "TLS 1.2 Server Enabled", Fmt(tls12), "1 or OS Default", tls12 == 0 ? "FAIL" : "PASS");

            if (GetServiceState("WinRM") != "Running")
            {
                AddH(c, "Remote", "WinRM Service", "Stopped / Disabled", "HTTPS if enabled", "PASS");
            }
            else
            {
                var tr = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    using (var lk = _ctx.OpenHklmSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener"))
                        if (lk != null) foreach (string sub in lk.GetSubKeyNames()) { if (Has(sub, "HTTPS")) tr.Add("HTTPS"); else if (Has(sub, "HTTP")) tr.Add("HTTP"); }
                }
                catch { }
                bool https = tr.Contains("HTTPS"), http = tr.Contains("HTTP");
                AddH(c, "Remote", "WinRM Listeners", tr.Count > 0 ? string.Join(", ", tr) : "None", "HTTPS only", (https && !http) ? "PASS" : (https ? "WARN" : "FAIL"));
                int? unenc = GetRegInt(@"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service", "AllowUnencrypted") ?? GetRegInt(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service", "allow_unencrypted");
                AddH(c, "Remote", "WinRM AllowUnencrypted", unenc == 1 ? "true" : "false", "false", (unenc == null || unenc == 0) ? "PASS" : "FAIL");
            }

            int? nla = GetRegInt(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication");
            AddH(c, "Remote", "RDP NLA Enforced", "RDPDisabled:" + Fmt(rdpDis) + " / NLA:" + Fmt(nla), "NLA=1 (or RDP off)", (rdpDis == 1 || nla == 1) ? "PASS" : "FAIL");

            int? sbLog = GetRegInt(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging");
            AddH(c, "Logging", "PowerShell ScriptBlock Logging", Fmt(sbLog), "1 (Enabled)", sbLog == 1 ? "PASS" : "WARN");

            int? modLog = GetRegInt(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging", "EnableModuleLogging");
            AddH(c, "Logging", "PowerShell Module Logging", Fmt(modLog), "1 (Enabled)", modLog == 1 ? "PASS" : "WARN");

            int? trLog = GetRegInt(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", "EnableTranscripting");
            AddH(c, "Logging", "PowerShell Transcription", Fmt(trLog), "1 (Enabled)", trLog == 1 ? "PASS" : "WARN");

            int? cmdAud = GetRegInt(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit", "ProcessCreationIncludeCmdLine_Enabled");
            AddH(c, "Logging", "Audit Process Command-Line", Fmt(cmdAud), "1 (Enabled)", cmdAud == 1 ? "PASS" : "WARN");

            int? uac = GetRegInt(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA");
            AddH(c, "OS", "UAC Enabled (EnableLUA)", Fmt(uac), "1 (Enabled)", uac == 1 ? "PASS" : "FAIL");

            var disFw = new List<string>();
            if (GetRegInt(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile", "EnableFirewall") == 0) disFw.Add("Domain");
            if (GetRegInt(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile", "EnableFirewall") == 0) disFw.Add("Private");
            if (GetRegInt(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile", "EnableFirewall") == 0) disFw.Add("Public");
            AddH(c, "OS", "Windows Firewall Profiles", disFw.Count == 0 ? "All Enabled" : ("Disabled: " + string.Join(", ", disFw)), "All Enabled", disFw.Count == 0 ? "PASS" : "FAIL");

            report.Hardening = report.Hardening
                .OrderBy(delegate(HardeningCheck x) { return x.Status == "FAIL" ? 0 : x.Status == "WARN" ? 1 : 2; })
                .ThenBy(delegate(HardeningCheck x) { return x.Category; })
                .ToList();
        }

        // =====================================================================
        // 5. TASK SCHEDULER (COM IDispatch) & LOCAL HOSTS TABLE
        // =====================================================================
        private static void CollectScheduledTasks(ServerReport report)
        {
            try
            {
                Type t = Type.GetTypeFromProgID("Schedule.Service");
                if (t == null) return;
                object sched = Activator.CreateInstance(t);
                if (_ctx.IsRemote) ComCall(sched, "Connect", _ctx.TargetHost);
                else ComCall(sched, "Connect");
                object root = ComCall(sched, "GetFolder", "\\");
                WalkTaskFolder(root, report.Tasks);
            }
            catch (Exception ex)
            {
                if (_ctx.IsRemote) _ctx.AddNote("Remote Task Scheduler unavailable on " + _ctx.TargetHost + " (" + ex.Message + ").");
            }
        }

        private static void WalkTaskFolder(object folder, List<ScheduledTaskItem> list)
        {
            if (folder == null) return;
            string fPath = Str(ComProp(folder, "Path"), "\\");
            if (fPath.StartsWith("\\Microsoft", StringComparison.OrdinalIgnoreCase)) return;

            IEnumerable tasks = ComCall(folder, "GetTasks", 0) as IEnumerable;
            if (tasks != null)
            {
                foreach (object task in tasks)
                {
                    try
                    {
                        string name = Str(ComProp(task, "Name"));
                        string path = fPath.EndsWith("\\") ? fPath : (fPath + "\\");
                        int stInt = ToInt(ComProp(task, "State"));
                        string stStr = stInt == 1 ? "Disabled" : stInt == 2 ? "Queued" : stInt == 3 ? "Ready" : stInt == 4 ? "Running" : "Unknown";

                        string runAs = "N/A";
                        var acts = new List<string>();
                        try
                        {
                            object def = ComProp(task, "Definition");
                            object prin = ComProp(def, "Principal");
                            runAs = Str(ComProp(prin, "UserId"), Str(ComProp(prin, "GroupId"), "N/A"));
                            IEnumerable actions = ComProp(def, "Actions") as IEnumerable;
                            if (actions != null)
                            {
                                foreach (object a in actions)
                                {
                                    if (ToInt(ComProp(a, "Type")) == 0)
                                        acts.Add((Str(ComProp(a, "Path")) + " " + Str(ComProp(a, "Arguments"))).Trim());
                                }
                            }
                        }
                        catch { }

                        object lrObj = ComProp(task, "LastRunTime");
                        DateTime lr = lrObj is DateTime ? (DateTime)lrObj : DateTime.MinValue;
                        int res = ToInt(ComProp(task, "LastTaskResult"));
                        bool failed = stStr != "Disabled" && !OkTaskCodes.Contains(res);

                        list.Add(new ScheduledTaskItem
                        {
                            Name = name,
                            Path = path,
                            State = stStr,
                            RunAs = runAs,
                            Action = acts.Count > 0 ? string.Join("; ", acts) : "(Non-Exec)",
                            LastRun = lr.Year > 1999 ? lr.ToString("yyyy-MM-dd HH:mm") : "Never",
                            ResultHex = string.Format("0x{0:X}", res),
                            Status = failed ? "FAIL" : "PASS"
                        });
                    }
                    catch { }
                }
            }

            IEnumerable subs = ComCall(folder, "GetFolders", 0) as IEnumerable;
            if (subs != null) foreach (object sub in subs) WalkTaskFolder(sub, list);
        }

        private static void CollectHostsFile(ServerReport report)
        {
            try
            {
                string hp = _ctx.IsRemote
                    ? (@"\\" + _ctx.TargetHost + @"\ADMIN$\System32\drivers\etc\hosts")
                    : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
                if (!File.Exists(hp)) return;
                foreach (string raw in File.ReadAllLines(hp))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("#")) continue;
                string comment = "";
                int h = line.IndexOf('#');
                if (h >= 0) { comment = line.Substring(h + 1).Trim(); line = line.Substring(0, h).Trim(); }
                string[] parts = line.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length >= 2)
                        report.Hosts.Add(new HostsEntry { IpAddress = parts[0], Hostnames = string.Join(", ", parts.Skip(1).ToArray()), Comment = comment });
                }
            }
            catch
            {
                if (_ctx.IsRemote) _ctx.AddNote("Remote hosts file not read (ADMIN$ share unavailable on " + _ctx.TargetHost + ").");
            }
        }

        // =====================================================================
        // 5B. EXECUTIVE FINDINGS ENGINE & 0-100 HEALTH SCORE
        // =====================================================================
        private static void EvaluateFindings(ServerReport r)
        {
            var f = r.Findings;

            // Patch Age
            if (r.LastPatchDaysAgo > 120)
                AddF(f, "FAIL", "Patches", "Last hotfix installed over 120 days ago", r.LastPatch, "Apply latest Windows Server cumulative updates promptly.", "sec-system");
            else if (r.LastPatchDaysAgo > 60)
                AddF(f, "WARN", "Patches", "Last hotfix installed over 60 days ago", r.LastPatch, "Plan Windows Update patching in the next maintenance window.", "sec-system");

            // Disk Free Space
            foreach (VolumeInfo v in r.Volumes)
            {
                if (v.FreePercent < 15.0)
                    AddF(f, "FAIL", "Storage", "Critical low disk space on " + v.Drive, v.FreeGB + " GB free / " + v.SizeGB + " GB (" + v.FreePercent + "%)", "Free disk space or expand volume immediately.", "sec-system");
                else if (v.FreePercent < 25.0)
                    AddF(f, "WARN", "Storage", "Low disk space on " + v.Drive, v.FreeGB + " GB free / " + v.SizeGB + " GB (" + v.FreePercent + "%)", "Monitor disk growth and clean old logs/backups.", "sec-system");
            }

            // Pending Reboot
            if (r.PendingReboot)
                AddF(f, "WARN", "System", "Server has a pending reboot", "Reason: " + r.PendingRebootReason, "Schedule a reboot before patching or migration.", "sec-system");

            // AV / EDR
            if (r.AvOverallStatus == "FAIL")
                AddF(f, "FAIL", "AV / EDR", "Antivirus / EDR protection inactive or missing", r.AvSummary, "Verify Defender or enterprise AV/EDR agent is running and signatures are updated.", "sec-health");
            else if (r.AvOverallStatus == "WARN")
                AddF(f, "WARN", "AV / EDR", "Antivirus / EDR warning detected", r.AvSummary, "Check AV signature age or agent health in Daily Health section.", "sec-health");

            // 24h Events
            if (r.EventCriticalCount24h > 0)
                AddF(f, "FAIL", "Event Logs", r.EventCriticalCount24h + " Critical event(s) in last 24 hours", "System & Application logs", "Investigate top Critical Event IDs immediately.", "sec-health");
            if (r.EventErrorCount24h > 0)
                AddF(f, "WARN", "Event Logs", r.EventErrorCount24h + (r.EventScanCapped ? "+" : "") + " Error event(s) in last 24 hours", r.RecentEvents.Count + " unique event source/ID group(s)", "Review recurring Error Event IDs for failing services or apps.", "sec-health");

            // Time Sync
            if (!Eq(r.TimeServiceState, "Running"))
                AddF(f, "WARN", "Time Sync", "Windows Time service (W32Time) is not running", "State: " + r.TimeServiceState, "Start W32Time to prevent Kerberos/AD time skew.", "sec-health");

            // Stopped Auto Services
            int osStoppedWarn = 0;
            foreach (ServiceDetailItem s in r.VendorAndAlertServices)
            {
                if (s.Status == "FAIL")
                    AddF(f, "FAIL", "Services", "Stopped automatic vendor service: " + s.DisplayName, s.ServiceName + " (RunAs: " + s.RunAs + ")", "Start the service or switch Startup Type to Manual/Disabled if unused.", "sec-services");
                else if (s.Status == "WARN")
                    osStoppedWarn++;
            }
            if (osStoppedWarn > 0)
                AddF(f, "WARN", "Services", osStoppedWarn + " automatic OS service(s) stopped", "Non-whitelisted Windows services", "Verify whether stopped OS services should be running.", "sec-services");

            // SSL Certificates
            foreach (CertificateItem c in r.Certificates)
            {
                if (c.Status == "FAIL")
                    AddF(f, "FAIL", "SSL Cert", "Expired SSL certificate: " + c.Subject, "Expired on " + c.ExpiresOn + " (" + c.DaysRemaining + "d)", "Renew or remove expired certificate from LocalMachine\\My.", "sec-certs");
                else if (c.Status == "WARN")
                    AddF(f, "WARN", "SSL Cert", "SSL certificate expiring soon: " + c.Subject, "Expires " + c.ExpiresOn + " (" + c.DaysRemaining + "d left)", "Renew certificate before expiration.", "sec-certs");
            }

            // Wide-Open Custom Firewall Rules
            int wideFw = r.CustomFirewallRules.Count(delegate(FirewallRuleItem fw) { return fw.Status == "WARN"; });
            if (wideFw > 0)
                AddF(f, "WARN", "Firewall", wideFw + " wide-open custom inbound firewall rule(s)", "Action=Allow, Ports=Any, Program=Any", "Restrict custom inbound rules to specific ports or executables.", "sec-certs");

            // Security Hardening
            int hardWarn = 0;
            foreach (HardeningCheck h in r.Hardening)
            {
                if (h.Status == "FAIL")
                    AddF(f, "FAIL", "Security", h.Control, "Current: " + h.Current, "Recommended: " + h.Recommended, "sec-hardening");
                else if (h.Status == "WARN")
                    hardWarn++;
            }
            if (hardWarn > 0)
                AddF(f, "WARN", "Security", hardWarn + " security hardening control(s) below recommended baseline", "Review WARN rows in Security Hardening Baseline", "Harden logging, LSA protection, or NTLM/SMB client settings per policy.", "sec-hardening");

            // Failed Scheduled Tasks
            foreach (ScheduledTaskItem t in r.Tasks)
            {
                if (t.Status == "FAIL")
                    AddF(f, "FAIL", "Tasks", "Custom scheduled task failed: " + t.Name, "Result " + t.ResultHex + " (Last run: " + t.LastRun + ")", "Check task credentials, script path, and Task Scheduler history.", "sec-tasks");
            }

            // Extra Local Admins
            int extraAdmins = r.LocalAdmins.Count(delegate(LocalAdminMember a) { return a.Status == "WARN"; });
            if (extraAdmins > 0)
                AddF(f, "WARN", "Access", extraAdmins + " non-default local administrator account(s)", "Members of Administrators (S-1-5-32-544)", "Confirm extra local admin accounts are authorized.", "sec-admins");

            // Role Modules
            foreach (RoleModuleReport m in r.RoleModules)
            {
                if (m.Status == "FAIL" || m.Status == "WARN")
                    AddF(f, m.Status, "Roles", "Role module alert: " + m.RoleName, "Status: " + m.Status, "Inspect role health table for stopped services or degraded components.", "sec-roles");
            }

            r.Findings = f.OrderBy(delegate(FindingItem x) { return x.Severity == "FAIL" ? 0 : 1; }).ToList();

            int critCount = r.Findings.Count(delegate(FindingItem x) { return x.Severity == "FAIL"; });
            int warnCount = r.Findings.Count(delegate(FindingItem x) { return x.Severity == "WARN"; });
            r.HealthScore = Math.Max(0, 100 - (critCount * 12) - (warnCount * 4));
        }

        private static void AddF(List<FindingItem> list, string sev, string cat, string finding, string detail, string rec, string secId)
        {
            list.Add(new FindingItem { Severity = sev, Category = cat, Finding = finding, Detail = detail, Recommendation = rec, SectionId = secId });
        }

        // =====================================================================
        // 6. COMBINED OFFLINE HTML + EMBEDDED JSON REPORT BUILDER (SIDEBAR + FINDINGS)
        // =====================================================================
        private static string BuildHtml(ServerReport r, string rawJson)
        {
            int totalH = r.Hardening.Count;
            int passH = r.Hardening.Count(delegate(HardeningCheck x) { return x.Status == "PASS"; });
            int failH = r.Hardening.Count(delegate(HardeningCheck x) { return x.Status == "FAIL"; });
            int warnH = r.Hardening.Count(delegate(HardeningCheck x) { return x.Status == "WARN"; });

            int critF = r.Findings.Count(delegate(FindingItem x) { return x.Severity == "FAIL"; });
            int warnF = r.Findings.Count(delegate(FindingItem x) { return x.Severity == "WARN"; });
            int failedTasks = r.Tasks.Count(delegate(ScheduledTaskItem x) { return x.Status == "FAIL"; });
            int stoppedSvc = r.VendorAndAlertServices.Count(delegate(ServiceDetailItem x) { return x.Status == "FAIL"; });
            int expCerts = r.Certificates.Count(delegate(CertificateItem x) { return x.Status == "FAIL"; });
            int warnCerts = r.Certificates.Count(delegate(CertificateItem x) { return x.Status == "WARN"; });
            int vendorApps = r.InstalledSoftware.Count(delegate(InstalledSoftwareItem x) { return x.IsThirdParty; });
            int vendorSvcs = r.VendorAndAlertServices.Count(delegate(ServiceDetailItem x) { return x.Category.StartsWith("Vendor"); });
            int vendorPorts = r.ListeningPorts.Count(delegate(ListeningPortItem x) { return x.IsVendorProcess; });
            int critEvents = r.EventCriticalCount24h;

            string scoreStatus = r.HealthScore >= 80 ? "PASS" : (r.HealthScore >= 50 ? "WARN" : "FAIL");
            string scoreColor = r.HealthScore >= 80 ? "#10b981" : (r.HealthScore >= 50 ? "#f59e0b" : "#e11d48");
            string healthSecStatus = (critEvents > 0 || r.AvOverallStatus == "FAIL") ? "FAIL" : (r.EventErrorCount24h > 0 || r.AvOverallStatus == "WARN" || !Eq(r.TimeServiceState, "Running") ? "WARN" : "PASS");
            VolumeInfo lowVol = r.Volumes.OrderBy(delegate(VolumeInfo v) { return v.FreePercent; }).FirstOrDefault();
            string diskStatus = lowVol == null ? "PASS" : (lowVol.FreePercent < 15 ? "FAIL" : lowVol.FreePercent < 25 ? "WARN" : "PASS");
            string diskMain = lowVol != null ? (lowVol.Drive + " " + lowVol.FreePercent + "% free") : "N/A";
            string certStatus = expCerts > 0 ? "FAIL" : (warnCerts > 0 ? "WARN" : "INFO");
            string diskRebootStatus = (diskStatus == "FAIL" || r.LastPatchDaysAgo > 120) ? "FAIL" : ((diskStatus == "WARN" || r.PendingReboot || r.LastPatchDaysAgo > 60) ? "WARN" : "PASS");

            var sb = new StringBuilder(90000);
            sb.AppendLine("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
            sb.AppendLine("<title>WinSercheck (Dev) - " + E(r.Hostname) + "</title><style>");
            sb.AppendLine(":root{--bg:#f8fafc;--card:#fff;--border:#e2e8f0;--text:#0f172a;--muted:#64748b;--navy:#0f172a;--indigo:#4f46e5;--side:#fff;--hover:#f8fafc;--kv:#f8fafc}");
            sb.AppendLine("body.dark{--bg:#0b1120;--card:#111827;--border:#1f2937;--text:#f1f5f9;--muted:#94a3b8;--navy:#020617;--side:#0f172a;--hover:#1e293b;--kv:#1e293b}");
            sb.AppendLine("*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.45}");
            sb.AppendLine(".mono{font-family:Consolas,ui-monospace,monospace;font-size:12px;word-break:break-all}");
            sb.AppendLine("header{background:var(--navy);color:#fff;padding:12px 20px;position:sticky;top:0;z-index:30;border-bottom:1px solid #1e293b}");
            sb.AppendLine(".hdr-flex{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;max-width:1540px;margin:0 auto}h1{margin:0;font-size:17px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}");
            sb.AppendLine(".ver-pill{font-size:11px;background:#451a03;color:#fde68a;border:1px solid #b45309;padding:2px 9px;border-radius:99px;font-weight:600}.meta{font-size:12px;color:#94a3b8;margin-top:2px}");
            sb.AppendLine(".btn{background:#1e293b;color:#e2e8f0;border:1px solid #334155;border-radius:7px;padding:6px 11px;font-size:12px;font-weight:600;cursor:pointer}.btn:hover{background:#334155}");
            sb.AppendLine(".shell{display:flex;max-width:1540px;margin:0 auto;align-items:flex-start}");
            sb.AppendLine(".sidebar{width:260px;flex-shrink:0;position:sticky;top:62px;max-height:calc(100vh - 62px);overflow-y:auto;background:var(--side);border-right:1px solid var(--border);padding:14px 12px}");
            sb.AppendLine(".side-in{width:100%;padding:7px 10px;border:1px solid var(--border);border-radius:8px;font-size:12px;background:var(--bg);color:var(--text);margin-bottom:10px}");
            sb.AppendLine(".nav-item{display:flex;justify-content:space-between;align-items:center;padding:7px 9px;border-radius:7px;color:var(--text);text-decoration:none;font-size:12px;font-weight:500;margin-bottom:2px;cursor:pointer}");
            sb.AppendLine(".nav-item:hover{background:var(--hover)}.nav-cnt{font-size:11px;background:var(--kv);color:var(--muted);border:1px solid var(--border);padding:1px 7px;border-radius:99px;font-weight:600}");
            sb.AppendLine("main{flex:1;min-width:0;padding:18px 22px}");
            sb.AppendLine(".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(185px,1fr));gap:12px;margin-bottom:16px}.kpi{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:13px 14px}");
            sb.AppendLine(".kpi-lbl{font-size:11px;font-weight:700;text-transform:uppercase;color:var(--muted);display:flex;justify-content:space-between;align-items:center}.kpi-val{font-size:18px;font-weight:700;margin-top:6px}.kpi-sub{font-size:12px;color:var(--muted);margin-top:3px}");
            sb.AppendLine(".bar{height:6px;background:var(--border);border-radius:99px;margin-top:8px;overflow:hidden}.bar>div{height:100%;border-radius:99px}");
            sb.AppendLine(".toolbar{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:12px;margin-bottom:14px;display:flex;flex-direction:column;gap:10px}.toolbar-row{display:flex;flex-wrap:wrap;gap:10px;justify-content:space-between;align-items:center}");
            sb.AppendLine(".toolbar input{flex:1;min-width:220px;max-width:440px;padding:7px 11px;border:1px solid var(--border);border-radius:8px;font-size:13px;background:var(--bg);color:var(--text)}.pills{display:flex;gap:6px;flex-wrap:wrap}");
            sb.AppendLine(".pill,.cat-pill{border:1px solid var(--border);background:var(--kv);color:var(--text);border-radius:7px;padding:5px 10px;font-size:12px;font-weight:600;cursor:pointer}.pill.active,.cat-pill.active{background:var(--indigo);color:#fff;border-color:var(--indigo)}");
            sb.AppendLine("details{background:var(--card);border:1px solid var(--border);border-radius:12px;margin-bottom:13px;overflow:hidden;scroll-margin-top:76px}summary{padding:13px 16px;font-weight:700;font-size:14px;cursor:pointer;list-style:none;display:flex;justify-content:space-between;align-items:center}");
            sb.AppendLine("summary::-webkit-details-marker{display:none}summary:hover{background:var(--hover)}.sum-sub{font-weight:500;font-size:12px;color:var(--muted);margin-left:8px}.sec-body{border-top:1px solid var(--border);padding:14px 16px;overflow-x:auto}");
            sb.AppendLine("table{width:100%;border-collapse:collapse;font-size:12px}th{text-align:left;font-size:11px;text-transform:uppercase;color:var(--muted);border-bottom:1px solid var(--border);padding:8px;white-space:nowrap}td{border-bottom:1px solid var(--border);padding:8px;vertical-align:top}tr:hover td{background:var(--hover)}");
            sb.AppendLine(".badge{display:inline-block;padding:2px 8px;border-radius:99px;font-size:11px;font-weight:700;white-space:nowrap}.b-PASS{background:#ecfdf5;color:#047857;border:1px solid #a7f3d0}.b-WARN{background:#fffbeb;color:#b45309;border:1px solid #fde68a}.b-FAIL{background:#fff1f2;color:#be123c;border:1px solid #fecdd3}.b-INFO{background:#f0f9ff;color:#0369a1;border:1px solid #bae6fd}.b-VENDOR{background:#eef2ff;color:#4338ca;border:1px solid #c7d2fe}");
            sb.AppendLine(".jump{color:var(--indigo);font-weight:600;text-decoration:none;white-space:nowrap}.jump:hover{text-decoration:underline}");
            sb.AppendLine(".kv-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin-bottom:14px}.kv{background:var(--kv);border:1px solid var(--border);border-radius:8px;padding:10px}.kv small{display:block;font-size:11px;color:var(--muted)}.kv strong{font-size:12px;word-break:break-word}.sub-hdr{margin:14px 0 8px;font-size:12px;font-weight:700;text-transform:uppercase;color:var(--muted)}.sub-hdr:first-child{margin-top:0}");
            sb.AppendLine("@media(max-width:960px){.sidebar{display:none}}@media print{.no-print,.sidebar{display:none!important}header{position:static}}");
            sb.AppendLine("</style></head><body>");

            string modeSuffix = Eq(r.ScanMode, "Local") ? "" : (" &middot; " + E(r.ScanMode));
            sb.AppendLine("<header><div class=\"hdr-flex\"><div><h1>" + E(r.Hostname) + " <span class=\"ver-pill\">v0.3-dev &middot; In Development</span> " + Badge(scoreStatus) + "</h1>");
            sb.AppendLine("<div class=\"meta\">" + E(r.OsName) + " (Build " + E(r.OsBuild) + ") &middot; Domain: " + E(r.Domain) + " &middot; Generated " + E(r.GeneratedAt) + modeSuffix + "</div></div>");
            sb.AppendLine("<div class=\"no-print\" style=\"display:flex;gap:8px;flex-wrap:wrap\"><button class=\"btn\" onclick=\"toggleTheme()\">Light / Dark</button><button class=\"btn\" onclick=\"downloadJson()\">Export JSON</button><button class=\"btn\" onclick=\"toggleAll(true)\">Expand All</button><button class=\"btn\" onclick=\"toggleAll(false)\">Collapse All</button><button class=\"btn\" onclick=\"window.print()\">Print / PDF</button></div></div></header>");

            sb.AppendLine("<div class=\"shell\">");

            // Left Sidebar TOC
            sb.AppendLine("<aside class=\"sidebar no-print\">");
            sb.AppendLine("<input id=\"navq\" class=\"side-in\" type=\"text\" placeholder=\"Filter sections...\" oninput=\"filterNav()\">");
            sb.AppendLine("<a class=\"nav-item\" onclick=\"jumpTo('sec-findings')\"><span>Executive Findings</span><span class=\"nav-cnt\">" + r.Findings.Count + "</span></a>");
            sb.AppendLine("<a class=\"nav-item\" onclick=\"jumpTo('sec-system')\"><span>System &amp; Network</span><span class=\"nav-cnt\">" + r.Volumes.Count + "</span></a>");
            sb.AppendLine("<a class=\"nav-item\" onclick=\"jumpTo('sec-health')\"><span>24h Events, AV &amp; NTP</span><span class=\"nav-cnt\">" + r.RecentEvents.Count + "</span></a>");
            sb.AppendLine("<a class=\"nav-item\" onclick=\"jumpTo('sec-software')\"><span>Installed Software</span><span class=\"nav-cnt\">" + r.InstalledSoftware.Count + "</span></a>");
            sb.AppendLine("<a class=\"nav-item\" onclick=\"jumpTo('sec-ports')\"><span>Listening Ports</span><span class=\"nav-cnt\">" + r.ListeningPorts.Count + "</span></a>");
            sb.AppendLine("<a class=\"nav-item\" onclick=\"jumpTo('sec-services')\"><span>Vendor Services</span><span class=\"nav-cnt\">" + r.VendorAndAlertServices.Count + "</span></a>");
            sb.AppendLine("<a class=\"nav-item\" onclick=\"jumpTo('sec-roles')\"><span>Windows Roles &amp; Features</span><span class=\"nav-cnt\">" + r.InstalledFeatures.Count + "</span></a>");
            sb.AppendLine("<a class=\"nav-item\" onclick=\"jumpTo('sec-hardening')\"><span>Security Hardening</span><span class=\"nav-cnt\">" + passH + "/" + totalH + "</span></a>");
            sb.AppendLine("<a class=\"nav-item\" onclick=\"jumpTo('sec-certs')\"><span>SSL Certs &amp; Firewall</span><span class=\"nav-cnt\">" + (r.Certificates.Count + r.CustomFirewallRules.Count) + "</span></a>");
            sb.AppendLine("<a class=\"nav-item\" onclick=\"jumpTo('sec-admins')\"><span>Admins, Shares &amp; Env</span><span class=\"nav-cnt\">" + (r.LocalAdmins.Count + r.Shares.Count) + "</span></a>");
            sb.AppendLine("<a class=\"nav-item\" onclick=\"jumpTo('sec-registry')\"><span>Registry &amp; Startup</span><span class=\"nav-cnt\">" + r.Registry.Count + "</span></a>");
            sb.AppendLine("<a class=\"nav-item\" onclick=\"jumpTo('sec-tasks')\"><span>Task Scheduler</span><span class=\"nav-cnt\">" + r.Tasks.Count + "</span></a>");
            sb.AppendLine("<a class=\"nav-item\" onclick=\"jumpTo('sec-hosts')\"><span>Local Hosts Table</span><span class=\"nav-cnt\">" + r.Hosts.Count + "</span></a>");
            sb.AppendLine("</aside>");

            sb.AppendLine("<main>");

            // KPIs (6 balanced cards with 0-100 Health Score)
            sb.AppendLine("<section class=\"kpis\">");
            sb.AppendLine("<div class=\"kpi\"><div class=\"kpi-lbl\">Health Score " + Badge(scoreStatus) + "</div><div class=\"kpi-val\">" + r.HealthScore + " / 100</div><div class=\"bar\"><div style=\"width:" + r.HealthScore + "%;background:" + scoreColor + "\"></div></div></div>");
            sb.AppendLine("<div class=\"kpi\"><div class=\"kpi-lbl\">Findings Summary " + Badge(critF > 0 ? "FAIL" : warnF > 0 ? "WARN" : "PASS") + "</div><div class=\"kpi-val\">" + critF + " Crit / " + warnF + " Warn</div><div class=\"kpi-sub\">" + passH + "/" + totalH + " hardening passed</div></div>");
            sb.AppendLine("<div class=\"kpi\"><div class=\"kpi-lbl\">24h Events &amp; AV/EDR " + Badge(healthSecStatus) + "</div><div class=\"kpi-val\">" + critEvents + " Crit / " + r.EventErrorCount24h + (r.EventScanCapped ? "+" : "") + " Err</div><div class=\"kpi-sub\">AV: " + E(r.AvSummary) + "</div></div>");
            sb.AppendLine("<div class=\"kpi\"><div class=\"kpi-lbl\">Vendor Apps &amp; Services " + Badge(stoppedSvc > 0 ? "FAIL" : "VENDOR") + "</div><div class=\"kpi-val\">" + vendorApps + " Vendor Apps</div><div class=\"kpi-sub\">" + vendorSvcs + " vendor services (" + r.InstalledSoftware.Count + " total)</div></div>");
            sb.AppendLine("<div class=\"kpi\"><div class=\"kpi-lbl\">Ports &amp; SSL Certs " + Badge(certStatus) + "</div><div class=\"kpi-val\">" + r.ListeningPorts.Count + " Active Ports</div><div class=\"kpi-sub\">" + vendorPorts + " vendor &middot; " + r.Certificates.Count + " SSL cert(s)</div></div>");
            sb.AppendLine("<div class=\"kpi\"><div class=\"kpi-lbl\">Disk, Patch &amp; Reboot " + Badge(diskRebootStatus) + "</div><div class=\"kpi-val\">" + E(diskMain) + "</div><div class=\"kpi-sub\">" + (r.PendingReboot ? "Reboot Pending" : "No Reboot") + " &middot; " + r.UptimeDays + "d up</div></div>");
            sb.AppendLine("</section>");

            if (r.ScanNotes != null && r.ScanNotes.Count > 0)
            {
                sb.AppendLine("<div style=\"background:var(--card);border:1px solid #f59e0b;border-left:4px solid #f59e0b;border-radius:10px;padding:10px 14px;margin-bottom:14px;font-size:12px\"><strong>Remote Scan Notes:</strong><ul style=\"margin:6px 0 0 18px;padding:0\">");
                foreach (string note in r.ScanNotes) sb.AppendLine("<li>" + E(note) + "</li>");
                sb.AppendLine("</ul></div>");
            }

            // 0. Executive Summary of Findings (Prioritized action table with jump links)
            sb.AppendLine("<details id=\"sec-findings\" class=\"sec-card\" data-cat=\"health\" open><summary><span>Executive Summary of Findings<span class=\"sum-sub\">" + critF + " action required, " + warnF + " warning(s)</span></span>" + Badge(critF > 0 ? "FAIL" : warnF > 0 ? "WARN" : "PASS") + "</summary><div class=\"sec-body\">");
            if (r.Findings.Count == 0)
            {
                sb.AppendLine("<p style=\"font-size:12px;color:#047857\">No Critical or Warning findings detected. Server looks healthy!</p>");
            }
            else
            {
                sb.AppendLine("<table><thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th><th>Recommended Action</th><th>Jump</th></tr></thead><tbody>");
                foreach (FindingItem fi in r.Findings)
                    sb.AppendLine("<tr class=\"filter-row\" data-status=\"" + E(fi.Severity) + "\" data-vendor=\"1\"><td>" + Badge(fi.Severity) + "</td><td><strong>" + E(fi.Category) + "</strong></td><td><strong>" + E(fi.Finding) + "</strong></td><td class=\"mono\">" + E(fi.Detail) + "</td><td>" + E(fi.Recommendation) + "</td><td><a class=\"jump\" href=\"#" + E(fi.SectionId) + "\" onclick=\"jumpTo('" + E(fi.SectionId) + "');return false;\">See &rarr;</a></td></tr>");
                sb.AppendLine("</tbody></table>");
            }
            sb.AppendLine("</div></details>");

            // Toolbar
            sb.AppendLine("<section class=\"toolbar no-print\"><div class=\"toolbar-row\"><input id=\"q\" type=\"text\" placeholder=\"Search findings, events, AV, apps, services, ports, firewall rules, certs, shares, tasks...\" oninput=\"applyFilters()\">");
            sb.AppendLine("<div class=\"pills\"><button class=\"pill active\" data-f=\"ALL\" onclick=\"setFilter(this)\">All Rows</button><button class=\"pill\" data-f=\"VENDOR\" onclick=\"setFilter(this)\">Vendor Only</button><button class=\"pill\" data-f=\"FAIL\" onclick=\"setFilter(this)\">Fail</button><button class=\"pill\" data-f=\"WARN\" onclick=\"setFilter(this)\">Warn</button><button class=\"pill\" data-f=\"PASS\" onclick=\"setFilter(this)\">Pass</button></div></div>");
            sb.AppendLine("<div class=\"pills\"><button class=\"cat-pill active\" data-cat=\"ALL\" onclick=\"setCategory(this)\">All Sections</button><button class=\"cat-pill\" data-cat=\"health\" onclick=\"setCategory(this)\">Findings, Events &amp; AV</button><button class=\"cat-pill\" data-cat=\"system\" onclick=\"setCategory(this)\">System, Shares, Admins &amp; Env</button><button class=\"cat-pill\" data-cat=\"vendor\" onclick=\"setCategory(this)\">Vendor Apps, Ports &amp; Services</button><button class=\"cat-pill\" data-cat=\"roles\" onclick=\"setCategory(this)\">Windows Roles &amp; Features</button><button class=\"cat-pill\" data-cat=\"security\" onclick=\"setCategory(this)\">Security, Firewall &amp; Certs</button><button class=\"cat-pill\" data-cat=\"ops\" onclick=\"setCategory(this)\">Registry, Tasks &amp; Hosts</button></div></section>");

            // 1. System Hardware, Storage & Network
            sb.AppendLine("<details id=\"sec-system\" class=\"sec-card\" data-cat=\"system\" open><summary><span>System Hardware, Storage &amp; Network<span class=\"sum-sub\">" + r.Volumes.Count + " volume(s), " + r.Network.Count + " NIC(s)</span></span>" + Badge(diskRebootStatus) + "</summary><div class=\"sec-body\">");
            sb.AppendLine("<div class=\"kv-grid\"><div class=\"kv\"><small>CPU</small><strong>" + E(r.Cpu) + "</strong></div><div class=\"kv\"><small>Memory</small><strong>" + E(r.Memory) + "</strong></div><div class=\"kv\"><small>Uptime &amp; Pending Reboot</small><strong>" + r.UptimeDays + "d &middot; " + (r.PendingReboot ? ("Pending (" + E(r.PendingRebootReason) + ")") : "Clean") + "</strong></div><div class=\"kv\"><small>Last Patch</small><strong>" + E(r.LastPatch) + "</strong></div></div>");
            sb.AppendLine("<div class=\"sub-hdr\">Volumes &amp; Storage</div><table><thead><tr><th>Drive</th><th>Label</th><th>FS</th><th>Free / Total</th><th>Free %</th></tr></thead><tbody>");
            foreach (VolumeInfo v in r.Volumes) sb.AppendLine("<tr><td><strong>" + E(v.Drive) + "</strong></td><td>" + E(v.Label) + "</td><td>" + E(v.FileSystem) + "</td><td class=\"mono\">" + v.FreeGB + " GB / " + v.SizeGB + " GB</td><td class=\"mono\">" + v.FreePercent + "%</td></tr>");
            sb.AppendLine("</tbody></table><div class=\"sub-hdr\">Network Interfaces</div><table><thead><tr><th>NIC</th><th>IP</th><th>Gateway</th><th>DNS</th><th>Mode</th></tr></thead><tbody>");
            foreach (NetworkInfo n in r.Network) sb.AppendLine("<tr><td>" + E(n.Nic) + "</td><td class=\"mono\">" + E(n.IpAddress) + "</td><td class=\"mono\">" + E(n.Gateway) + "</td><td class=\"mono\">" + E(n.DnsServers) + "</td><td>" + E(n.DhcpMode) + "</td></tr>");
            sb.AppendLine("</tbody></table></div></details>");

            // 2. Daily Health: 24h Event Logs (System & Application), Antivirus / EDR & Time Sync
            sb.AppendLine("<details id=\"sec-health\" class=\"sec-card\" data-cat=\"health\" open><summary><span>Daily Health: 24h Event Logs, Antivirus / EDR &amp; Time Sync<span class=\"sum-sub\">" + critEvents + " critical, " + r.EventErrorCount24h + (r.EventScanCapped ? "+" : "") + " error (24h) &middot; " + E(r.AvSummary) + "</span></span>" + Badge(healthSecStatus) + "</summary><div class=\"sec-body\">");
            sb.AppendLine("<div class=\"kv-grid\"><div class=\"kv\"><small>Antivirus / EDR</small><strong>" + E(r.AvSummary) + "</strong></div><div class=\"kv\"><small>W32Time Service</small><strong>" + E(r.TimeServiceState) + "</strong></div><div class=\"kv\"><small>Time Sync Type</small><strong>" + E(r.TimeSyncType) + "</strong></div><div class=\"kv\"><small>NTP Server(s)</small><strong>" + E(r.NtpServer) + "</strong></div></div>");

            sb.AppendLine("<div class=\"sub-hdr\">Antivirus, EDR &amp; Microsoft Defender Status</div>");
            sb.AppendLine("<table><thead><tr><th>Product</th><th>Detection Source</th><th>State</th><th>Details</th><th>Status</th></tr></thead><tbody>");
            foreach (AvProductItem av in r.AvProducts)
                sb.AppendLine("<tr class=\"filter-row\" data-status=\"" + E(av.Status) + "\" data-vendor=\"1\"><td><strong>" + E(av.Product) + "</strong></td><td class=\"mono\">" + E(av.Component) + "</td><td><strong>" + E(av.State) + "</strong></td><td class=\"mono\">" + E(av.Details) + "</td><td>" + Badge(av.Status) + "</td></tr>");
            sb.AppendLine("</tbody></table>");

            sb.AppendLine("<div class=\"sub-hdr\">Last 24 Hours Critical &amp; Error Events (System &amp; Application &mdash; Grouped" + (r.EventScanCapped ? ", capped at 2000/log" : "") + ")</div>");
            if (r.RecentEvents.Count == 0)
            {
                sb.AppendLine("<p style=\"font-size:12px;color:#047857\">No Critical or Error events recorded in System or Application logs over the last 24 hours.</p>");
            }
            else
            {
                sb.AppendLine("<table><thead><tr><th>Log</th><th>Level</th><th>Event ID</th><th>Source</th><th>Count</th><th>Latest Time</th><th>Sample Message</th><th>Status</th></tr></thead><tbody>");
                foreach (EventLogSummaryItem ev in r.RecentEvents)
                    sb.AppendLine("<tr class=\"filter-row\" data-status=\"" + E(ev.Status) + "\" data-vendor=\"0\"><td><strong>" + E(ev.LogName) + "</strong></td><td>" + E(ev.Level) + "</td><td class=\"mono\"><strong>" + ev.EventId + "</strong></td><td class=\"mono\">" + E(ev.Source) + "</td><td class=\"mono\"><strong>" + ev.Count + "</strong></td><td class=\"mono\">" + E(ev.LatestTime) + "</td><td>" + E(ev.SampleMessage) + "</td><td>" + Badge(ev.Status) + "</td></tr>");
                sb.AppendLine("</tbody></table>");
            }
            sb.AppendLine("</div></details>");

            // 3. Installed Vendor & System Software
            sb.AppendLine("<details id=\"sec-software\" class=\"sec-card\" data-cat=\"vendor\" open><summary><span>Installed Vendor &amp; System Software<span class=\"sum-sub\">" + vendorApps + " vendor / " + r.InstalledSoftware.Count + " total</span></span>" + Badge(vendorApps > 0 ? "VENDOR" : "INFO") + "</summary><div class=\"sec-body\">");
            if (r.InstalledSoftware.Count == 0) sb.AppendLine("<p style=\"font-size:12px;color:var(--muted)\">No installed software entries found.</p>");
            else
            {
                sb.AppendLine("<table><thead><tr><th>Application Name</th><th>Version</th><th>Publisher</th><th>Arch</th><th>Installed</th><th>Install Location</th></tr></thead><tbody>");
                foreach (InstalledSoftwareItem a in r.InstalledSoftware)
                    sb.AppendLine("<tr class=\"filter-row\" data-status=\"INFO\" data-vendor=\"" + (a.IsThirdParty ? "1" : "0") + "\"><td>" + (a.IsThirdParty ? (Badge("VENDOR") + " ") : "") + "<strong>" + E(a.Name) + "</strong></td><td class=\"mono\">" + E(a.Version) + "</td><td>" + E(a.Publisher) + "</td><td>" + E(a.Architecture) + "</td><td>" + E(a.InstallDate.Length == 0 ? "-" : a.InstallDate) + "</td><td class=\"mono\">" + E(a.InstallLocation.Length == 0 ? "-" : a.InstallLocation) + "</td></tr>");
                sb.AppendLine("</tbody></table>");
            }
            sb.AppendLine("</div></details>");

            // 4. Listening TCP / UDP Ports -> Process Map
            sb.AppendLine("<details id=\"sec-ports\" class=\"sec-card\" data-cat=\"vendor\" open><summary><span>Listening TCP / UDP Ports &rarr; Process Map<span class=\"sum-sub\">" + r.ListeningPorts.Count + " listener(s), " + vendorPorts + " vendor</span></span>" + Badge(vendorPorts > 0 ? "VENDOR" : "INFO") + "</summary><div class=\"sec-body\">");
            sb.AppendLine("<table><thead><tr><th>Proto</th><th>Bind IP : Port</th><th>Process (PID)</th><th>Source</th><th>Executable Path</th></tr></thead><tbody>");
            foreach (ListeningPortItem p in r.ListeningPorts)
                sb.AppendLine("<tr class=\"filter-row\" data-status=\"" + E(p.Status) + "\" data-vendor=\"" + (p.IsVendorProcess ? "1" : "0") + "\"><td><strong>" + E(p.Protocol) + "</strong></td><td class=\"mono\"><strong>" + E(p.LocalAddress) + ":" + p.Port + "</strong></td><td class=\"mono\"><strong>" + E(p.ProcessName) + "</strong> (" + p.Pid + ")</td><td>" + (p.IsVendorProcess ? Badge("VENDOR") : "<span style='color:var(--muted)'>Windows OS</span>") + "</td><td class=\"mono\">" + E(p.ExecutablePath) + "</td></tr>");
            sb.AppendLine("</tbody></table></div></details>");

            // 5. Vendor Services, Custom Service Accounts & Stopped Auto (Placed directly before Windows Roles & Features)
            string svcSt = stoppedSvc > 0 ? "FAIL" : (r.VendorAndAlertServices.Any(delegate(ServiceDetailItem x) { return x.Status == "WARN"; }) ? "WARN" : "INFO");
            sb.AppendLine("<details id=\"sec-services\" class=\"sec-card\" data-cat=\"vendor\" open><summary><span>Vendor Services, Custom Service Accounts &amp; Stopped Auto<span class=\"sum-sub\">" + r.VendorAndAlertServices.Count + " item(s)</span></span>" + Badge(svcSt) + "</summary><div class=\"sec-body\">");
            if (r.VendorAndAlertServices.Count == 0) sb.AppendLine("<p style=\"font-size:12px;color:var(--muted)\">No vendor services or stopped automatic services detected.</p>");
            else
            {
                sb.AppendLine("<table><thead><tr><th>Display Name / Service</th><th>Type</th><th>Start / State</th><th>Run-As Account</th><th>Executable Path</th><th>Status</th></tr></thead><tbody>");
                foreach (ServiceDetailItem s in r.VendorAndAlertServices)
                {
                    bool iv = s.Category.StartsWith("Vendor") || s.Category.StartsWith("Custom");
                    sb.AppendLine("<tr class=\"filter-row\" data-status=\"" + E(s.Status) + "\" data-vendor=\"" + (iv ? "1" : "0") + "\"><td><strong>" + E(s.DisplayName) + "</strong><div class=\"mono\" style=\"color:var(--muted)\">" + E(s.ServiceName) + "</div></td><td>" + (iv ? Badge("VENDOR") : Badge("INFO")) + " <span style=\"font-size:11px\">" + E(s.Category) + "</span></td><td>" + E(s.StartMode) + " / <strong>" + E(s.State) + "</strong></td><td class=\"mono\">" + E(s.RunAs) + "</td><td class=\"mono\">" + E(s.BinaryPath) + "</td><td>" + Badge(s.Status) + "</td></tr>");
                }
                sb.AppendLine("</tbody></table>");
            }
            sb.AppendLine("</div></details>");

            // 6a. Windows Roles & Features Installed (Directly after Vendor Services)
            sb.AppendLine("<details id=\"sec-roles\" class=\"sec-card\" data-cat=\"roles\"><summary><span>Windows Roles &amp; Features Installed<span class=\"sum-sub\">" + r.InstalledFeatures.Count + " installed role(s) &amp; feature(s)</span></span>" + Badge("PASS") + "</summary><div class=\"sec-body\">");
            if (r.InstalledFeatures.Count == 0) sb.AppendLine("<p style=\"font-size:12px;color:var(--muted)\">No Win32_ServerFeature items returned.</p>");
            else
            {
                sb.AppendLine("<table><thead><tr><th>Feature ID</th><th>Parent ID</th><th>Windows Role / Feature Name</th></tr></thead><tbody>");
                foreach (InstalledFeatureItem f in r.InstalledFeatures)
                    sb.AppendLine("<tr class=\"filter-row\" data-status=\"PASS\" data-vendor=\"0\"><td class=\"mono\">" + f.Id + "</td><td class=\"mono\">" + f.ParentId + "</td><td><strong>" + E(f.Name) + "</strong></td></tr>");
                sb.AppendLine("</tbody></table>");
            }
            sb.AppendLine("</div></details>");

            // 6b. Auto-Detected Windows Role & Database Modules
            foreach (RoleModuleReport mod in r.RoleModules)
            {
                sb.AppendLine("<details class=\"sec-card\" data-cat=\"roles\" open><summary><span>" + E(mod.RoleName) + "</span>" + Badge(mod.Status) + "</summary><div class=\"sec-body\">");
                if (mod.Summary.Count > 0)
                {
                    sb.AppendLine("<div class=\"kv-grid\">");
                    foreach (KeyValuePair<string, string> kv in mod.Summary) sb.AppendLine("<div class=\"kv\"><small>" + E(kv.Key) + "</small><strong>" + E(kv.Value) + "</strong></div>");
                    sb.AppendLine("</div>");
                }
                if (mod.Rows.Count > 0)
                {
                    sb.AppendLine("<div class=\"sub-hdr\">" + E(mod.TableTitle) + "</div><table><thead><tr>");
                    foreach (string col in mod.Columns) sb.Append("<th>" + E(col) + "</th>");
                    sb.AppendLine("</tr></thead><tbody>");
                    foreach (List<string> row in mod.Rows)
                    {
                        string rs = row.Count > 0 ? row[row.Count - 1] : "PASS";
                        sb.Append("<tr class=\"filter-row\" data-status=\"" + E(rs) + "\" data-vendor=\"1\">");
                        for (int i = 0; i < row.Count; i++)
                            sb.Append(i == row.Count - 1 ? ("<td>" + Badge(row[i]) + "</td>") : ("<td class=\"" + (i == 0 ? "" : "mono") + "\">" + E(row[i]) + "</td>"));
                        sb.AppendLine("</tr>");
                    }
                    sb.AppendLine("</tbody></table>");
                }
                sb.AppendLine("</div></details>");
            }

            // 7. Security Hardening Baseline
            sb.AppendLine("<details id=\"sec-hardening\" class=\"sec-card\" data-cat=\"security\" open><summary><span>Security Hardening Baseline (" + passH + "/" + totalH + " Passed)</span>" + Badge(failH > 0 ? "FAIL" : warnH > 0 ? "WARN" : "PASS") + "</summary><div class=\"sec-body\"><table><thead><tr><th>Category</th><th>Control</th><th>Current Value</th><th>Recommended</th><th>Status</th></tr></thead><tbody>");
            foreach (HardeningCheck c in r.Hardening)
                sb.AppendLine("<tr class=\"filter-row\" data-status=\"" + E(c.Status) + "\" data-vendor=\"0\"><td><strong>" + E(c.Category) + "</strong></td><td>" + E(c.Control) + "</td><td class=\"mono\">" + E(c.Current) + "</td><td>" + E(c.Recommended) + "</td><td>" + Badge(c.Status) + "</td></tr>");
            sb.AppendLine("</tbody></table></div></details>");

            // 8. SSL Certificates & Custom Inbound Firewall Rules
            sb.AppendLine("<details id=\"sec-certs\" class=\"sec-card\" data-cat=\"security\" open><summary><span>SSL Certificates (" + r.Certificates.Count + ") &amp; Custom Inbound Firewall Rules (" + r.CustomFirewallRules.Count + ")</span>" + Badge(certStatus) + "</summary><div class=\"sec-body\">");
            sb.AppendLine("<div class=\"sub-hdr\">LocalMachine\\My SSL / Server Certificates</div>");
            if (r.Certificates.Count == 0) sb.AppendLine("<p style=\"font-size:12px;color:var(--muted)\">No certificates in LocalMachine\\My.</p>");
            else
            {
                sb.AppendLine("<table><thead><tr><th>Subject</th><th>Friendly Name</th><th>Issuer</th><th>Expires</th><th>Days Left</th><th>Thumbprint</th><th>Status</th></tr></thead><tbody>");
                foreach (CertificateItem cert in r.Certificates)
                    sb.AppendLine("<tr class=\"filter-row\" data-status=\"" + E(cert.Status) + "\" data-vendor=\"1\"><td><strong>" + E(cert.Subject) + "</strong></td><td>" + E(cert.FriendlyName) + "</td><td>" + E(cert.Issuer) + "</td><td class=\"mono\">" + E(cert.ExpiresOn) + "</td><td class=\"mono\"><strong>" + cert.DaysRemaining + "d</strong></td><td class=\"mono\">" + E(cert.ThumbprintShort) + "</td><td>" + Badge(cert.Status) + "</td></tr>");
                sb.AppendLine("</tbody></table>");
            }
            sb.AppendLine("<div class=\"sub-hdr\">Custom Inbound Firewall Rules</div>");
            if (r.CustomFirewallRules.Count == 0) sb.AppendLine("<p style=\"font-size:12px;color:var(--muted)\">No custom non-built-in inbound firewall rules found.</p>");
            else
            {
                sb.AppendLine("<table><thead><tr><th>Rule Name</th><th>Action</th><th>Proto</th><th>Ports</th><th>Program</th><th>Profiles</th><th>Status</th></tr></thead><tbody>");
                foreach (FirewallRuleItem fw in r.CustomFirewallRules)
                    sb.AppendLine("<tr class=\"filter-row\" data-status=\"" + E(fw.Status) + "\" data-vendor=\"1\"><td><strong>" + E(fw.Name) + "</strong></td><td>" + E(fw.Action) + "</td><td>" + E(fw.Protocol) + "</td><td class=\"mono\">" + E(fw.LocalPorts) + "</td><td class=\"mono\">" + E(fw.Program) + "</td><td>" + E(fw.Profiles) + "</td><td>" + Badge(fw.Status) + "</td></tr>");
                sb.AppendLine("</tbody></table>");
            }
            sb.AppendLine("</div></details>");

            // 9. Local Admins, Custom Shares & Env Vars
            sb.AppendLine("<details id=\"sec-admins\" class=\"sec-card\" data-cat=\"system\" open><summary><span>Local Admins (" + r.LocalAdmins.Count + "), Custom SMB Shares (" + r.Shares.Count + ") &amp; Environment Vars (" + r.EnvironmentVars.Count + ")</span>" + Badge("INFO") + "</summary><div class=\"sec-body\">");
            sb.AppendLine("<div class=\"sub-hdr\">Local Administrators Group</div><table><thead><tr><th>Account</th><th>Type</th><th>Scope</th><th>Status</th></tr></thead><tbody>");
            foreach (LocalAdminMember a in r.LocalAdmins)
                sb.AppendLine("<tr class=\"filter-row\" data-status=\"" + E(a.Status) + "\" data-vendor=\"1\"><td class=\"mono\"><strong>" + E(a.Account) + "</strong></td><td>" + E(a.AccountType) + "</td><td>" + E(a.DomainOrScope) + "</td><td>" + Badge(a.Status) + "</td></tr>");
            sb.AppendLine("</tbody></table><div class=\"sub-hdr\">Custom SMB Shares</div>");
            if (r.Shares.Count == 0) sb.AppendLine("<p style=\"font-size:12px;color:var(--muted)\">No custom SMB shares.</p>");
            else
            {
                sb.AppendLine("<table><thead><tr><th>Share</th><th>Path</th><th>Description</th></tr></thead><tbody>");
                foreach (SmbShareItem sh in r.Shares) sb.AppendLine("<tr class=\"filter-row\" data-status=\"INFO\" data-vendor=\"1\"><td><strong>" + E(sh.Name) + "</strong></td><td class=\"mono\">" + E(sh.Path) + "</td><td>" + E(sh.Description) + "</td></tr>");
                sb.AppendLine("</tbody></table>");
            }
            sb.AppendLine("<div class=\"sub-hdr\">Custom System Environment Variables &amp; Vendor PATH</div>");
            if (r.EnvironmentVars.Count == 0) sb.AppendLine("<p style=\"font-size:12px;color:var(--muted)\">No custom system variables.</p>");
            else
            {
                sb.AppendLine("<table><thead><tr><th>Type</th><th>Name</th><th>Value</th></tr></thead><tbody>");
                foreach (EnvVarItem ev in r.EnvironmentVars) sb.AppendLine("<tr class=\"filter-row\" data-status=\"INFO\" data-vendor=\"1\"><td>" + E(ev.Kind) + "</td><td class=\"mono\"><strong>" + E(ev.Name) + "</strong></td><td class=\"mono\">" + E(ev.Value) + "</td></tr>");
                sb.AppendLine("</tbody></table>");
            }
            sb.AppendLine("</div></details>");

            // 10. Registry, Tasks & Hosts
            sb.AppendLine("<details id=\"sec-registry\" class=\"sec-card\" data-cat=\"ops\"><summary><span>Registry &amp; Startup</span>" + Badge(r.PendingReboot ? "WARN" : "PASS") + "</summary><div class=\"sec-body\"><table><thead><tr><th>Setting</th><th>Value</th><th>Status</th></tr></thead><tbody>");
            foreach (RegistryItem reg in r.Registry) sb.AppendLine("<tr class=\"filter-row\" data-status=\"" + E(reg.Status) + "\" data-vendor=\"1\"><td>" + E(reg.Setting) + "</td><td class=\"mono\">" + E(reg.Value) + "</td><td>" + Badge(reg.Status) + "</td></tr>");
            sb.AppendLine("</tbody></table></div></details>");

            sb.AppendLine("<details id=\"sec-tasks\" class=\"sec-card\" data-cat=\"ops\" open><summary><span>Task Scheduler (Custom Tasks: " + r.Tasks.Count + ")</span>" + Badge(failedTasks > 0 ? "FAIL" : "PASS") + "</summary><div class=\"sec-body\">");
            if (r.Tasks.Count == 0) sb.AppendLine("<p style=\"font-size:12px;color:var(--muted)\">No custom non-Microsoft scheduled tasks found.</p>");
            else
            {
                sb.AppendLine("<table><thead><tr><th>Task</th><th>Run As</th><th>Action</th><th>Last Run</th><th>Result</th><th>Status</th></tr></thead><tbody>");
                foreach (ScheduledTaskItem t in r.Tasks) sb.AppendLine("<tr class=\"filter-row\" data-status=\"" + E(t.Status) + "\" data-vendor=\"1\"><td><strong>" + E(t.Name) + "</strong><div class=\"mono\" style=\"color:var(--muted)\">" + E(t.Path) + "</div></td><td class=\"mono\">" + E(t.RunAs) + "</td><td class=\"mono\">" + E(t.Action) + "</td><td>" + E(t.LastRun) + "</td><td class=\"mono\">" + E(t.ResultHex) + "</td><td>" + Badge(t.Status) + "</td></tr>");
                sb.AppendLine("</tbody></table>");
            }
            sb.AppendLine("</div></details>");

            sb.AppendLine("<details id=\"sec-hosts\" class=\"sec-card\" data-cat=\"ops\" open><summary><span>Local Hosts Table (etc\\hosts: " + r.Hosts.Count + " active)</span>" + Badge(r.Hosts.Count > 0 ? "INFO" : "PASS") + "</summary><div class=\"sec-body\">");
            if (r.Hosts.Count == 0) sb.AppendLine("<p style=\"font-size:12px;color:#047857\">Clean (no custom entries in drivers\\etc\\hosts).</p>");
            else
            {
                sb.AppendLine("<table><thead><tr><th>IP Address</th><th>Hostnames</th><th>Comment</th></tr></thead><tbody>");
                foreach (HostsEntry h in r.Hosts) sb.AppendLine("<tr class=\"filter-row\" data-status=\"INFO\" data-vendor=\"1\"><td class=\"mono\"><strong>" + E(h.IpAddress) + "</strong></td><td class=\"mono\">" + E(h.Hostnames) + "</td><td>" + E(h.Comment) + "</td></tr>");
                sb.AppendLine("</tbody></table>");
            }
            sb.AppendLine("</div></details></main></div>");

            string safeEmbeddedJson = rawJson.Replace("</script>", "<\\/script>");
            sb.AppendLine("<script id=\"embedded-snapshot\" type=\"application/json\">" + safeEmbeddedJson + "</script>");
            sb.AppendLine("<script>");
            sb.AppendLine("var curFilter='ALL',curCat='ALL';");
            sb.AppendLine("function setFilter(b){curFilter=b.getAttribute('data-f');var ps=document.querySelectorAll('.pill');for(var i=0;i<ps.length;i++)ps[i].classList.toggle('active',ps[i]===b);applyFilters();}");
            sb.AppendLine("function setCategory(b){curCat=b.getAttribute('data-cat');var cs=document.querySelectorAll('.cat-pill');for(var i=0;i<cs.length;i++)cs[i].classList.toggle('active',cs[i]===b);var sc=document.querySelectorAll('.sec-card');for(var j=0;j<sc.length;j++)sc[j].style.display=(curCat==='ALL'||sc[j].getAttribute('data-cat')===curCat)?'':'none';}");
            sb.AppendLine("function applyFilters(){var q=(document.getElementById('q').value||'').toLowerCase();var rs=document.querySelectorAll('.filter-row');for(var i=0;i<rs.length;i++){var r=rs[i],st=(r.getAttribute('data-status')||'').toUpperCase(),iv=r.getAttribute('data-vendor')==='1',txt=r.textContent.toLowerCase();var ok=curFilter==='ALL'||(curFilter==='VENDOR'?iv:st===curFilter);r.style.display=((!q||txt.indexOf(q)>=0)&&ok)?'':'none';}}");
            sb.AppendLine("function filterNav(){var q=(document.getElementById('navq').value||'').toLowerCase();var ns=document.querySelectorAll('.nav-item');for(var i=0;i<ns.length;i++){ns[i].style.display=(!q||ns[i].textContent.toLowerCase().indexOf(q)>=0)?'flex':'none';}}");
            sb.AppendLine("function jumpTo(id){var el=document.getElementById(id);if(!el)return;el.style.display='';el.open=true;el.scrollIntoView({behavior:'smooth',block:'start'});}");
            sb.AppendLine("function toggleAll(o){var ds=document.querySelectorAll('details');for(var i=0;i<ds.length;i++)ds[i].open=o;}");
            sb.AppendLine("function toggleTheme(){document.body.classList.toggle('dark');}");
            sb.AppendLine("function downloadJson(){var raw=document.getElementById('embedded-snapshot').textContent;var obj=JSON.parse(raw);var blob=new Blob([JSON.stringify(obj,null,2)],{type:'application/json'});var a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='" + E(r.Hostname.Split('.')[0]) + "_winsercheck.json';document.body.appendChild(a);a.click();a.remove();}");
            sb.AppendLine("</script></body></html>");

            return sb.ToString();
        }

        // =====================================================================
        // COMPACT HELPERS
        // =====================================================================
        private static void CollectRemoteListeningPorts(List<ListeningPortItem> ports, HashSet<string> seenPorts, Dictionary<int, ProcInfo> procMap, string winDir)
        {
            try
            {
                var scope = _ctx.GetScope(@"root\StandardCimv2", false);
                scope.Connect();
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT LocalAddress, LocalPort, OwningProcess, State FROM MSFT_NetTCPConnection WHERE State = 2")))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        string ip = Str(SafeWmi(o, "LocalAddress"));
                        if (ip.Length == 0 || Has(ip, ":")) continue;
                        int port = ToInt(SafeWmi(o, "LocalPort"));
                        int pid = ToInt(SafeWmi(o, "OwningProcess"));
                        ProcInfo pi = LookupProc(pid, procMap);
                        bool isVendor = IsVendorExe(pi.Path, winDir, pid);
                        if (port >= 49152 && !isVendor) continue;
                        string key = "TCP:" + ip + ":" + port + ":" + pid;
                        if (!seenPorts.Add(key)) continue;
                        ports.Add(new ListeningPortItem { Protocol = "TCP", LocalAddress = ip, Port = port, Pid = pid, ProcessName = pi.Name, ExecutablePath = pi.Path.Length == 0 ? "(System / Protected)" : pi.Path, IsVendorProcess = isVendor, Status = "INFO" });
                    }
                }
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT LocalAddress, LocalPort, OwningProcess FROM MSFT_NetUDPEndpoint")))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        string ip = Str(SafeWmi(o, "LocalAddress"));
                        if (ip.Length == 0 || Has(ip, ":")) continue;
                        int port = ToInt(SafeWmi(o, "LocalPort"));
                        int pid = ToInt(SafeWmi(o, "OwningProcess"));
                        ProcInfo pi = LookupProc(pid, procMap);
                        bool isVendor = IsVendorExe(pi.Path, winDir, pid);
                        if (!isVendor && port > 10000) continue;
                        string key = "UDP:" + ip + ":" + port + ":" + pid;
                        if (!seenPorts.Add(key)) continue;
                        ports.Add(new ListeningPortItem { Protocol = "UDP", LocalAddress = ip, Port = port, Pid = pid, ProcessName = pi.Name, ExecutablePath = pi.Path.Length == 0 ? "(System / Protected)" : pi.Path, IsVendorProcess = isVendor, Status = "INFO" });
                    }
                }
            }
            catch (Exception ex)
            {
                _ctx.AddNote("Remote listening ports unavailable via root\\StandardCimv2 on " + _ctx.TargetHost + " (" + ex.Message + ").");
            }
        }

        private static X509Store OpenMachineMyStore()
        {
            return _ctx.IsRemote
                ? new X509Store(@"\\" + _ctx.TargetHost + @"\My", StoreLocation.LocalMachine)
                : new X509Store(StoreName.My, StoreLocation.LocalMachine);
        }

        private static string SanitizeFileName(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) return "server";
            char[] bad = Path.GetInvalidFileNameChars();
            var sb = new StringBuilder(name.Length);
            for (int i = 0; i < name.Length; i++)
                sb.Append(Array.IndexOf(bad, name[i]) >= 0 ? '_' : name[i]);
            return sb.ToString();
        }

        private static Dictionary<int, ProcInfo> BuildProcessMap()
        {
            var map = new Dictionary<int, ProcInfo>();
            try
            {
                using (var s = _ctx.QueryWmi("SELECT ProcessId, Name, ExecutablePath FROM Win32_Process"))
                    foreach (ManagementObject o in s.Get())
                        map[ToInt(o["ProcessId"])] = new ProcInfo { Name = Str(o["Name"]), Path = Str(o["ExecutablePath"]) };
            }
            catch { }
            return map;
        }

        private static ProcInfo LookupProc(int pid, Dictionary<int, ProcInfo> map)
        {
            if (pid == 0) return new ProcInfo { Name = "Idle", Path = "" };
            if (pid == 4) return new ProcInfo { Name = "System", Path = @"C:\Windows\System32\ntoskrnl.exe" };
            ProcInfo pi;
            if (map.TryGetValue(pid, out pi)) return pi;
            if (!_ctx.IsRemote)
            {
                try { using (Process p = Process.GetProcessById(pid)) return new ProcInfo { Name = p.ProcessName, Path = "" }; }
                catch { }
            }
            return new ProcInfo { Name = "PID " + pid, Path = "" };
        }

        private static bool IsVendorExe(string path, string winDir, int pid)
        {
            if (pid <= 4 || path.Length == 0) return false;
            return !path.StartsWith(winDir, StringComparison.OrdinalIgnoreCase) && !Has(path, @"\Windows Defender\");
        }

        private static string ExtractExe(string cmd)
        {
            if (cmd.Length == 0) return "";
            if (cmd.StartsWith("\"")) { int q = cmd.IndexOf('"', 1); if (q > 1) return cmd.Substring(1, q - 1); }
            int idx = cmd.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            return idx > 0 ? cmd.Substring(0, idx + 4) : cmd.Split(' ')[0];
        }

        private static object SafeWmi(ManagementObject o, string prop) { try { return o[prop]; } catch { return null; } }
        private static object ComProp(object obj, string name) { return obj.GetType().InvokeMember(name, BindingFlags.GetProperty, null, obj, null); }
        private static object ComCall(object obj, string name, params object[] args) { return obj.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, obj, args); }
        private static void AddH(List<HardeningCheck> list, string cat, string ctrl, string cur, string rec, string st) { list.Add(new HardeningCheck { Category = cat, Control = ctrl, Current = cur, Recommended = rec, Status = st }); }
        private static bool ServiceExists(string name) { try { using (var sc = _ctx.IsRemote ? new ServiceController(name, _ctx.TargetHost) : new ServiceController(name)) { var s = sc.Status; return true; } } catch { return false; } }
        private static string GetServiceState(string name) { try { using (var sc = _ctx.IsRemote ? new ServiceController(name, _ctx.TargetHost) : new ServiceController(name)) return sc.Status.ToString(); } catch { return "Not Installed"; } }
        private static bool KeyExists(string path) { try { using (var k = _ctx.OpenHklmSubKey(path)) return k != null; } catch { return false; } }
        private static object GetRegValue(string path, string name) { try { using (var k = _ctx.OpenHklmSubKey(path)) return k != null ? k.GetValue(name) : null; } catch { return null; } }
        private static int? GetRegInt(string path, string name) { object v = GetRegValue(path, name); int i; return (v != null && int.TryParse(v.ToString(), out i)) ? (int?)i : null; }
        private static string Fmt(int? v) { return v.HasValue ? v.Value.ToString() : "Not Configured"; }
        private static string GetIisConfigPath() { return _ctx.IsRemote ? (@"\\" + _ctx.TargetHost + @"\ADMIN$\System32\inetsrv\config\applicationHost.config") : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"inetsrv\config\applicationHost.config"); }
        private static string Str(object v, string def = "") { return v != null ? v.ToString().Trim() : def; }
        private static int ToInt(object v, int def = 0) { int i; return (v != null && int.TryParse(v.ToString(), out i)) ? i : def; }
        private static double ToDouble(object v) { double d; return (v != null && double.TryParse(v.ToString(), out d)) ? d : 0.0; }
        private static bool ToBool(object v) { bool b; return (v != null && bool.TryParse(v.ToString(), out b)) && b; }
        private static bool Eq(string a, string b) { return string.Equals(a, b, StringComparison.OrdinalIgnoreCase); }
        private static bool Has(string s, string sub) { return s != null && s.IndexOf(sub, StringComparison.OrdinalIgnoreCase) >= 0; }
        private static string E(string s) { return WebUtility.HtmlEncode(s ?? ""); }
        private static string Badge(string st) { return "<span class=\"badge b-" + E(st) + "\">" + E(st) + "</span>"; }
    }
}
