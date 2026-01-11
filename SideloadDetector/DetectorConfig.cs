using System.Text.Json;

namespace SideloadDetect;

public sealed class DetectorConfig
{
    public string SysmonLogName { get; set; } = "Microsoft-Windows-Sysmon/Operational";
    public bool ReadExistingEvents { get; set; }
    public bool MonitorFileCreateEvents { get; set; } = true;
    public int MinScore { get; set; } = 60;
    public int RecentWriteWindowMinutes { get; set; } = 30;
    public int ProcessCacheTtlMinutes { get; set; } = 240;
    public int FileCreateCacheTtlMinutes { get; set; } = 240;
    public int ChannelCapacity { get; set; } = 8192;
    public bool VerifySignatures { get; set; } = true;
    public bool StrictHighRiskSystemDllLocations { get; set; } = true;
    public string[] AllowedHighRiskSystemDllDirectories { get; set; } = [];
    public string[] ModuleExtensionsToAnalyze { get; set; } = [".dll"];

    public string[] SuppressedProcessImagePrefixes { get; set; } = [];
    public string[] SuppressedDllPathPrefixes { get; set; } = [];
    public string[] SuppressedPublisherSubstrings { get; set; } = [];

    public string[] SuspiciousParentImageNames { get; set; } =
    [
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "wmic.exe",
    ];

    public string[] HighRiskSystemDllNames { get; set; } =
    [
        "dwmapi.dll",
        "version.dll",
        "winmm.dll",
        "dbghelp.dll",
        "wtsapi32.dll",
        "cryptbase.dll",
        "msimg32.dll",
        "winhttp.dll",
        "userenv.dll",
        "vaultcli.dll",
    ];

    public static DetectorConfig Load(string? path, TextWriter? log)
    {
        var defaults = new DetectorConfig();
        if (string.IsNullOrWhiteSpace(path))
            return defaults;

        try
        {
            if (!File.Exists(path))
            {
                log?.WriteLine($"Config not found: `{path}` (using defaults).");
                return defaults;
            }

            var json = File.ReadAllText(path);
            var loaded = JsonSerializer.Deserialize<DetectorConfig>(json, new JsonSerializerOptions
            {
                AllowTrailingCommas = true,
                PropertyNameCaseInsensitive = true,
                ReadCommentHandling = JsonCommentHandling.Skip,
            });

            if (loaded is null)
                return defaults;

            if (!string.IsNullOrWhiteSpace(loaded.SysmonLogName))
                defaults.SysmonLogName = loaded.SysmonLogName;

            defaults.ReadExistingEvents = loaded.ReadExistingEvents;
            defaults.MonitorFileCreateEvents = loaded.MonitorFileCreateEvents;
            if (loaded.MinScore > 0)
                defaults.MinScore = loaded.MinScore;
            if (loaded.RecentWriteWindowMinutes > 0)
                defaults.RecentWriteWindowMinutes = loaded.RecentWriteWindowMinutes;
            if (loaded.ProcessCacheTtlMinutes > 0)
                defaults.ProcessCacheTtlMinutes = loaded.ProcessCacheTtlMinutes;
            if (loaded.FileCreateCacheTtlMinutes > 0)
                defaults.FileCreateCacheTtlMinutes = loaded.FileCreateCacheTtlMinutes;
            if (loaded.ChannelCapacity > 0)
                defaults.ChannelCapacity = loaded.ChannelCapacity;
            defaults.VerifySignatures = loaded.VerifySignatures;
            defaults.StrictHighRiskSystemDllLocations = loaded.StrictHighRiskSystemDllLocations;
            if (loaded.AllowedHighRiskSystemDllDirectories is { Length: > 0 })
                defaults.AllowedHighRiskSystemDllDirectories = loaded.AllowedHighRiskSystemDllDirectories;
            if (loaded.ModuleExtensionsToAnalyze is { Length: > 0 })
                defaults.ModuleExtensionsToAnalyze = loaded.ModuleExtensionsToAnalyze;
            if (loaded.SuppressedProcessImagePrefixes is { Length: > 0 })
                defaults.SuppressedProcessImagePrefixes = loaded.SuppressedProcessImagePrefixes;
            if (loaded.SuppressedDllPathPrefixes is { Length: > 0 })
                defaults.SuppressedDllPathPrefixes = loaded.SuppressedDllPathPrefixes;
            if (loaded.SuppressedPublisherSubstrings is { Length: > 0 })
                defaults.SuppressedPublisherSubstrings = loaded.SuppressedPublisherSubstrings;

            if (loaded.SuspiciousParentImageNames is { Length: > 0 })
                defaults.SuspiciousParentImageNames = loaded.SuspiciousParentImageNames;
            if (loaded.HighRiskSystemDllNames is { Length: > 0 })
                defaults.HighRiskSystemDllNames = loaded.HighRiskSystemDllNames;

            return defaults;
        }
        catch (Exception ex)
        {
            log?.WriteLine($"Failed to load config `{path}` (using defaults): {ex.Message}");
            return defaults;
        }
    }
}
