using SideloadDetect.Output;
using SideloadDetect.Sysmon;

namespace SideloadDetect.Detection;

public sealed class SideloadingAnalyzer
{
    private readonly SignatureCache _signatureCache;
    private readonly DirectoryWriteabilityCache _directoryWriteabilityCache;
    private readonly FileCreateCache _fileCreateCache;

    public SideloadingAnalyzer(SignatureCache signatureCache, DirectoryWriteabilityCache directoryWriteabilityCache, FileCreateCache fileCreateCache)
    {
        _signatureCache = signatureCache;
        _directoryWriteabilityCache = directoryWriteabilityCache;
        _fileCreateCache = fileCreateCache;
    }

    public DetectionResult Analyze(SysmonImageLoadEvent imageLoad, ProcessInfo? processInfo, DetectorConfig config)
    {
        var findings = new List<Finding>();
        var nowUtc = imageLoad.TimestampUtc;

        var exePath = processInfo?.Image ?? imageLoad.Image;
        var dllPath = imageLoad.ImageLoaded;

        SignatureInfo? exeSignature = processInfo?.Signature;
        if (exeSignature is null && config.VerifySignatures && !string.IsNullOrWhiteSpace(exePath))
            exeSignature = _signatureCache.GetOrAdd(exePath!, verify: true);

        var dllSignature = BuildDllSignature(imageLoad, config);

        if (IsSuppressed(exePath, dllPath, exeSignature, dllSignature, config))
        {
            return new DetectionResult
            {
                TimestampUtc = nowUtc,
                Score = 0,
                Severity = "Info",
                ProcessGuid = imageLoad.ProcessGuid,
                ProcessId = imageLoad.ProcessId ?? processInfo?.ProcessId,
                Image = exePath,
                CommandLine = processInfo?.CommandLine,
                ParentImage = processInfo?.ParentImage,
                User = processInfo?.User,
                IntegrityLevel = processInfo?.IntegrityLevel,
                ImageSignature = exeSignature,
                DllPath = dllPath,
                DllSignature = dllSignature,
                Findings = Array.Empty<Finding>(),
            };
        }

        var dllIsTrusted = dllSignature.IsTrusted == true;

        if (!string.IsNullOrWhiteSpace(dllPath))
        {
            // UNC path is always suspicious, even for trusted DLLs (network-based attack vector)
            if (PathHeuristics.IsUncPath(dllPath))
                findings.Add(new Finding("dll_unc_path", 40, $"DLL loaded from UNC path: {dllPath}"));

            var dllDir = SafeGetDirectory(dllPath);
            if (!string.IsNullOrWhiteSpace(dllDir) && !dllIsTrusted)
            {
                var maybeUserWritable = PathHeuristics.IsProbablyUserWritablePath(dllDir);
                if (maybeUserWritable && _directoryWriteabilityCache.IsWritableByCurrentUser(dllDir))
                    findings.Add(new Finding("dll_user_writable_dir", 40, $"DLL loaded from user-writable directory: {dllDir}"));
            }

            var dllName = SafeGetFileName(dllPath);
            var isHighRiskName =
                !string.IsNullOrWhiteSpace(dllName) &&
                config.HighRiskSystemDllNames.Any(x => string.Equals(x, dllName, StringComparison.OrdinalIgnoreCase));

            if (!string.IsNullOrWhiteSpace(dllName) && !dllIsTrusted)
            {
                var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                var system32 = Path.Combine(windir, "System32", dllName);
                var syswow64 = Path.Combine(windir, "SysWOW64", dllName);

                var isSystemDllName = File.Exists(system32) || File.Exists(syswow64);
                if (isSystemDllName && !PathHeuristics.IsUnderDirectory(dllPath, windir))
                {
                    findings.Add(new Finding("system_dll_loaded_outside_windows", 25, $"System DLL name loaded outside Windows directory: {dllName} => {dllPath}"));
                }

                if (config.StrictHighRiskSystemDllLocations && isHighRiskName)
                {
                    var defaultAllowedDirs = new[]
                    {
                        Path.Combine(windir, "System32"),
                        Path.Combine(windir, "SysWOW64"),
                        Path.Combine(windir, "WinSxS"),
                    };

                    var allowedDirs = config.AllowedHighRiskSystemDllDirectories is { Length: > 0 }
                        ? config.AllowedHighRiskSystemDllDirectories
                        : defaultAllowedDirs;

                    var allowed = allowedDirs.Any(dir =>
                    {
                        var expanded = Environment.ExpandEnvironmentVariables(dir);
                        return PathHeuristics.IsUnderDirectory(dllPath, expanded);
                    });

                    if (!allowed)
                        findings.Add(new Finding("high_risk_dll_unexpected_dir", 35, $"High-risk DLL loaded from unexpected directory: {dllName} => {dllPath}"));
                }
            }

            if (!string.IsNullOrWhiteSpace(exePath) && !dllIsTrusted)
            {
                var exeDir = SafeGetDirectory(exePath);
                var loadedDllDir = SafeGetDirectory(dllPath);
                if (!string.IsNullOrWhiteSpace(exeDir) &&
                    !string.IsNullOrWhiteSpace(loadedDllDir) &&
                    string.Equals(Path.GetFullPath(exeDir), Path.GetFullPath(loadedDllDir), StringComparison.OrdinalIgnoreCase))
                {
                    findings.Add(new Finding("dll_loaded_from_exe_dir", 20, $"DLL loaded from executable directory: {loadedDllDir}"));
                }

                var exeMaybeWritable = !string.IsNullOrWhiteSpace(exeDir) && PathHeuristics.IsProbablyUserWritablePath(exeDir);
                if (exeMaybeWritable && exeDir is not null && _directoryWriteabilityCache.IsWritableByCurrentUser(exeDir))
                    findings.Add(new Finding("exe_in_user_writable_dir", 25, $"Executable running from user-writable directory: {exeDir}"));
            }

            var recentWindow = TimeSpan.FromMinutes(config.RecentWriteWindowMinutes);
            var lastWriteUtc = TryGetLastWriteUtc(dllPath);
            if (!dllIsTrusted && lastWriteUtc is { } lw && nowUtc - lw >= TimeSpan.Zero && nowUtc - lw <= recentWindow)
                findings.Add(new Finding("dll_recently_written", 20, $"DLL modified recently: {dllPath} (LastWriteUtc={lw:O})"));

            if (!dllIsTrusted && lastWriteUtc is { } dllWrite && !string.IsNullOrWhiteSpace(exePath))
            {
                var exeWriteUtc = TryGetLastWriteUtc(exePath);
                if (exeWriteUtc is { } exeWrite && dllWrite > exeWrite)
                {
                    var delta = dllWrite - exeWrite;
                    findings.Add(new Finding("dll_modified_after_exe", 25, $"DLL modified after EXE was created: DLL={dllWrite:O}, EXE={exeWrite:O}, Delta={delta.TotalHours:F1}h"));
                }
            }

            if (_fileCreateCache.TryGet(dllPath, out var createInfo) &&
                createInfo is not null &&
                nowUtc - createInfo.TimestampUtc >= TimeSpan.Zero &&
                nowUtc - createInfo.TimestampUtc <= recentWindow)
            {
                var sameProcessGuid =
                    createInfo.ProcessGuid is not null &&
                    imageLoad.ProcessGuid is not null &&
                    createInfo.ProcessGuid == imageLoad.ProcessGuid;

                var creator = string.IsNullOrWhiteSpace(createInfo.Image) ? "unknown" : createInfo.Image;
                var points = sameProcessGuid ? 35 : 20;
                var correlation = sameProcessGuid ? "same ProcessGuid" : "path-only";
                findings.Add(new Finding("dll_created_recently", points, $"DLL created recently by {creator}: {dllPath} (CreateEvtUtc={createInfo.TimestampUtc:O}, Corr={correlation})"));
            }
        }

        if (!string.IsNullOrWhiteSpace(processInfo?.ParentImage))
        {
            var parentName = SafeGetFileName(processInfo.ParentImage);
            if (!string.IsNullOrWhiteSpace(parentName) &&
                config.SuspiciousParentImageNames.Any(x => string.Equals(x, parentName, StringComparison.OrdinalIgnoreCase)))
            {
                findings.Add(new Finding("suspicious_parent_process", 20, $"Suspicious parent process: {parentName}"));
            }
        }

        if (exeSignature?.IsTrusted == true && dllSignature.IsTrusted == false)
        {
            findings.Add(new Finding(
                "trusted_exe_untrusted_dll",
                35,
                $"Trusted executable loaded untrusted/unsigned DLL (EXE={exePath}, DLL={dllPath}, DllStatus={dllSignature.Status})"));
        }
        else if (exeSignature?.IsSigned == true && dllSignature.IsSigned == false)
        {
            findings.Add(new Finding(
                "signed_exe_unsigned_dll",
                60,
                $"Signed executable loaded unsigned DLL (EXE={exePath}, DLL={dllPath})"));
        }
        else if (exeSignature?.IsSigned == true && dllSignature.IsTrusted == false)
        {
            findings.Add(new Finding(
                "signed_exe_untrusted_dll",
                20,
                $"Signed executable loaded untrusted DLL (EXE={exePath}, DLL={dllPath}, DllStatus={dllSignature.Status})"));
        }

        var score = findings.Sum(f => f.Score);
        return new DetectionResult
        {
            TimestampUtc = nowUtc,
            Score = score,
            Severity = SeverityFromScore(score),
            ProcessGuid = imageLoad.ProcessGuid,
            ProcessId = imageLoad.ProcessId ?? processInfo?.ProcessId,
            Image = exePath,
            CommandLine = processInfo?.CommandLine,
            ParentImage = processInfo?.ParentImage,
            User = processInfo?.User,
            IntegrityLevel = processInfo?.IntegrityLevel,
            ImageSignature = exeSignature,
            DllPath = dllPath,
            DllSignature = dllSignature,
            Findings = findings,
        };
    }

    private static bool IsSuppressed(string? exePath, string? dllPath, SignatureInfo? exeSignature, SignatureInfo dllSignature, DetectorConfig config)
    {
        if (MatchesAnyPathPrefix(exePath, config.SuppressedProcessImagePrefixes))
            return true;
        if (MatchesAnyPathPrefix(dllPath, config.SuppressedDllPathPrefixes))
            return true;

        if (config.SuppressedPublisherSubstrings.Length > 0)
        {
            if (MatchesAnySubstring(exeSignature?.Publisher, config.SuppressedPublisherSubstrings))
                return true;
            if (MatchesAnySubstring(dllSignature.Publisher, config.SuppressedPublisherSubstrings))
                return true;
        }

        return false;
    }

    private static bool MatchesAnyPathPrefix(string? path, string[] prefixes)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;
        if (prefixes.Length == 0)
            return false;

        var normalizedPath = NormalizePath(path);
        foreach (var prefix in prefixes)
        {
            if (string.IsNullOrWhiteSpace(prefix))
                continue;

            var expanded = Environment.ExpandEnvironmentVariables(prefix).Trim();
            if (string.IsNullOrWhiteSpace(expanded))
                continue;

            var normalizedPrefix = NormalizePath(expanded);
            if (string.Equals(normalizedPath, normalizedPrefix, StringComparison.OrdinalIgnoreCase))
                return true;

            if (normalizedPath.StartsWith(PathHeuristics.NormalizeForPrefix(normalizedPrefix), StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static bool MatchesAnySubstring(string? value, string[] substrings)
    {
        if (string.IsNullOrWhiteSpace(value))
            return false;
        if (substrings.Length == 0)
            return false;

        foreach (var substring in substrings)
        {
            if (string.IsNullOrWhiteSpace(substring))
                continue;

            if (value.Contains(substring, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static string NormalizePath(string path)
    {
        try { return Path.GetFullPath(path).TrimEnd(); }
        catch { return path.TrimEnd(); }
    }

    private SignatureInfo BuildDllSignature(SysmonImageLoadEvent imageLoad, DetectorConfig config)
    {
        if (imageLoad.Signed is { } sysmonSigned)
        {
            var status = imageLoad.SignatureStatus?.Trim();
            var isTrusted = sysmonSigned && string.Equals(status, "Valid", StringComparison.OrdinalIgnoreCase);
            var publisher = string.IsNullOrWhiteSpace(imageLoad.Signature) ? null : imageLoad.Signature;

            return new SignatureInfo(IsSigned: sysmonSigned, IsTrusted: isTrusted, Publisher: publisher, Status: status ?? "Unknown");
        }

        if (config.VerifySignatures && !string.IsNullOrWhiteSpace(imageLoad.ImageLoaded))
            return _signatureCache.GetOrAdd(imageLoad.ImageLoaded!, verify: true);

        return new SignatureInfo(IsSigned: null, IsTrusted: null, Publisher: null, Status: "Unknown");
    }

    private static string SeverityFromScore(int score) =>
        score switch
        {
            >= 90 => "High",
            >= 60 => "Medium",
            >= 40 => "Low",
            _ => "Info",
        };

    private static DateTimeOffset? TryGetLastWriteUtc(string path)
    {
        try
        {
            if (!File.Exists(path))
                return null;
            return File.GetLastWriteTimeUtc(path);
        }
        catch
        {
            return null;
        }
    }

    private static string? SafeGetDirectory(string path)
    {
        try { return Path.GetDirectoryName(path); } catch { return null; }
    }

    private static string? SafeGetFileName(string path)
    {
        try { return Path.GetFileName(path); } catch { return null; }
    }
}
