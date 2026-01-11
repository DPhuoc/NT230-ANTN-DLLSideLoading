using System.Diagnostics.Eventing.Reader;
using SideloadDetect.Detection;
using SideloadDetect.Output;
using SideloadDetect.Sysmon;

namespace SideloadDetect;

public sealed class Scanner
{
    private readonly DetectorConfig _config;
    private readonly TextWriter _output;
    private readonly TextWriter _log;
    private readonly ProcessCache _processCache;
    private readonly SignatureCache _signatureCache;
    private readonly FileCreateCache _fileCreateCache;
    private readonly DirectoryWriteabilityCache _directoryWriteabilityCache;
    private readonly SideloadingAnalyzer _analyzer;

    public Scanner(DetectorConfig config, TextWriter output, TextWriter log)
    {
        _config = config;
        _output = output;
        _log = log;

        _processCache = new ProcessCache(TimeSpan.FromMinutes(config.ProcessCacheTtlMinutes));
        _signatureCache = new SignatureCache();
        _fileCreateCache = new FileCreateCache(TimeSpan.FromMinutes(config.FileCreateCacheTtlMinutes));
        _directoryWriteabilityCache = new DirectoryWriteabilityCache();
        _analyzer = new SideloadingAnalyzer(_signatureCache, _directoryWriteabilityCache, _fileCreateCache);
    }

    public void Run(int? scanHours)
    {
        var eventIds = _config.MonitorFileCreateEvents ? new[] { 1, 7, 11 } : new[] { 1, 7 };
        var query = BuildQuery(_config.SysmonLogName, eventIds, scanHours);

        _log.WriteLine($"Scanning `{_config.SysmonLogName}` for Sysmon Event IDs {string.Join(", ", eventIds)}...");
        if (scanHours.HasValue)
            _log.WriteLine($"  Time range: last {scanHours} hours");
        _log.WriteLine();

        var results = new List<DetectionResult>();
        var eventCount = 0;

        using var logReader = new EventLogReader(query);
        while (logReader.ReadEvent() is { } record)
        {
            using (record)
            {
                eventCount++;
                try
                {
                    var xml = record.ToXml();
                    if (!SysmonEventParser.TryParse(xml, out var parsed, out _))
                        continue;

                    switch (parsed)
                    {
                        case SysmonProcessCreateEvent processCreate:
                            OnProcessCreate(processCreate);
                            break;

                        case SysmonFileCreateEvent fileCreate:
                            OnFileCreate(fileCreate);
                            break;

                        case SysmonImageLoadEvent imageLoad:
                            var result = OnImageLoad(imageLoad);
                            if (result is not null && result.Score >= _config.MinScore)
                                results.Add(result);
                            break;
                    }
                }
                catch
                {
                    // Skip problematic events
                }
            }
        }

        _log.WriteLine($"Scanned {eventCount} events.");
        _log.WriteLine();

        PrintResults(results);
    }

    private void OnProcessCreate(SysmonProcessCreateEvent processCreate)
    {
        if (processCreate.ProcessGuid is null)
            return;

        SignatureInfo? signature = null;
        if (_config.VerifySignatures && !string.IsNullOrWhiteSpace(processCreate.Image))
            signature = _signatureCache.GetOrAdd(processCreate.Image!, verify: true);

        _processCache.Upsert(new ProcessInfo
        {
            ProcessGuid = processCreate.ProcessGuid.Value,
            ProcessId = processCreate.ProcessId,
            Image = processCreate.Image,
            CommandLine = processCreate.CommandLine,
            CurrentDirectory = processCreate.CurrentDirectory,
            User = processCreate.User,
            IntegrityLevel = processCreate.IntegrityLevel,
            ParentImage = processCreate.ParentImage,
            ParentCommandLine = processCreate.ParentCommandLine,
            StartTimeUtc = processCreate.TimestampUtc,
            LastSeenUtc = processCreate.TimestampUtc,
            Signature = signature,
        });
    }

    private void OnFileCreate(SysmonFileCreateEvent fileCreate)
    {
        if (!_config.MonitorFileCreateEvents)
            return;

        if (string.IsNullOrWhiteSpace(fileCreate.TargetFilename))
            return;

        var target = fileCreate.TargetFilename!;
        if (!target.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
            return;

        _fileCreateCache.Upsert(new FileCreateInfo(
            TimestampUtc: fileCreate.TimestampUtc,
            ProcessGuid: fileCreate.ProcessGuid,
            ProcessId: fileCreate.ProcessId,
            Image: fileCreate.Image,
            User: null,
            TargetFilename: target));
    }

    private DetectionResult? OnImageLoad(SysmonImageLoadEvent imageLoad)
    {
        if (imageLoad.ProcessGuid is null)
            return null;

        if (!ShouldAnalyzeModule(imageLoad.ImageLoaded, _config.ModuleExtensionsToAnalyze))
            return null;

        _processCache.Touch(imageLoad.ProcessGuid.Value, imageLoad.TimestampUtc);
        _processCache.TryGet(imageLoad.ProcessGuid.Value, out var processInfo);

        return _analyzer.Analyze(imageLoad, processInfo, _config);
    }

    private static bool ShouldAnalyzeModule(string? path, string[] extensions)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;

        if (extensions.Length == 0)
            return true;

        var ext = Path.GetExtension(path);
        if (string.IsNullOrWhiteSpace(ext))
            return false;

        foreach (var configured in extensions)
        {
            if (string.IsNullOrWhiteSpace(configured))
                continue;

            var normalized = configured.StartsWith('.') ? configured : "." + configured;
            if (string.Equals(ext, normalized, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private void PrintResults(List<DetectionResult> results)
    {
        if (results.Count == 0)
        {
            _output.WriteLine("No suspicious DLL sideloading detected.");
            return;
        }

        // Group by EXE and take highest scoring DLL per EXE+DLL pair
        var grouped = results
            .GroupBy(r => r.Image?.ToLowerInvariant() ?? "unknown")
            .OrderByDescending(g => g.Max(r => r.Score))
            .ToList();

        _output.WriteLine("=== DLL Sideloading Scan Results ===");
        _output.WriteLine();

        var totalFindings = 0;
        foreach (var exeGroup in grouped)
        {
            // Deduplicate by DLL path, keep highest score
            var dllResults = exeGroup
                .GroupBy(r => r.DllPath?.ToLowerInvariant() ?? "unknown")
                .Select(g => g.OrderByDescending(r => r.Score).First())
                .OrderByDescending(r => r.Score)
                .ToList();

            var topResult = dllResults.First();
            var severity = topResult.Severity;
            var maxScore = topResult.Score;
            var exePath = topResult.Image ?? "unknown";

            _output.WriteLine($"[{severity} {maxScore}] {exePath}");
            
            if (topResult.ImageSignature is not null)
                _output.WriteLine($"  EXE Signature: Signed={topResult.ImageSignature.IsSigned}, Trusted={topResult.ImageSignature.IsTrusted}");

            foreach (var result in dllResults)
            {
                totalFindings++;
                _output.WriteLine($"  └─ [{result.Score}] {result.DllPath}");
                _output.WriteLine($"     DLL Signature: Signed={result.DllSignature.IsSigned}, Trusted={result.DllSignature.IsTrusted}");
                
                foreach (var finding in result.Findings.OrderByDescending(f => f.Score))
                    _output.WriteLine($"       +{finding.Score} {finding.Id}");
            }

            _output.WriteLine();
        }

        _output.WriteLine($"Total: {grouped.Count} suspicious processes, {totalFindings} suspicious DLL loads");
    }

    private static EventLogQuery BuildQuery(string logName, int[] eventIds, int? scanHours)
    {
        var idFilter = eventIds.Length == 1
            ? $"EventID={eventIds[0]}"
            : $"({string.Join(" or ", eventIds.Select(id => $"EventID={id}"))})";

        string xpath;
        if (scanHours.HasValue)
        {
            var ms = (long)TimeSpan.FromHours(scanHours.Value).TotalMilliseconds;
            xpath = $"*[System[{idFilter} and TimeCreated[timediff(@SystemTime) <= {ms}]]]";
        }
        else
        {
            xpath = $"*[System[{idFilter}]]";
        }

        return new EventLogQuery(logName, PathType.LogName, xpath);
    }
}
