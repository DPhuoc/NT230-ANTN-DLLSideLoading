using System.Threading.Channels;
using SideloadDetect.Detection;
using SideloadDetect.Output;
using SideloadDetect.Sysmon;

namespace SideloadDetect;

public sealed class Detector
{
    private readonly DetectorConfig _config;
    private readonly IReporter _reporter;
    private readonly TextWriter _log;
    private readonly ProcessCache _processCache;
    private readonly SignatureCache _signatureCache;
    private readonly FileCreateCache _fileCreateCache;
    private readonly DirectoryWriteabilityCache _directoryWriteabilityCache;
    private readonly SideloadingAnalyzer _analyzer;

    public Detector(DetectorConfig config, IReporter reporter, TextWriter log)
    {
        _config = config;
        _reporter = reporter;
        _log = log;

        _processCache = new ProcessCache(TimeSpan.FromMinutes(config.ProcessCacheTtlMinutes));
        _signatureCache = new SignatureCache();
        _fileCreateCache = new FileCreateCache(TimeSpan.FromMinutes(config.FileCreateCacheTtlMinutes));
        _directoryWriteabilityCache = new DirectoryWriteabilityCache();
        _analyzer = new SideloadingAnalyzer(_signatureCache, _directoryWriteabilityCache, _fileCreateCache);
    }

    public async Task RunAsync(ChannelReader<string> events, CancellationToken cancellationToken)
    {
        var processed = 0L;
        await foreach (var xml in events.ReadAllAsync(cancellationToken))
        {
            processed++;

            if (!SysmonEventParser.TryParse(xml, out var parsed, out var parseError))
            {
                if (processed % 5000 == 0 && !string.IsNullOrWhiteSpace(parseError))
                    _log.WriteLine($"Sysmon parse warning: {parseError}");
                continue;
            }

            switch (parsed)
            {
                case SysmonProcessCreateEvent processCreate:
                    OnProcessCreate(processCreate);
                    break;

                case SysmonImageLoadEvent imageLoad:
                    await OnImageLoadAsync(imageLoad, cancellationToken);
                    break;

                case SysmonFileCreateEvent fileCreate:
                    OnFileCreate(fileCreate);
                    break;
            }

            if (processed % 1000 == 0)
            {
                var nowUtc = DateTimeOffset.UtcNow;
                _processCache.Prune(nowUtc);
                _fileCreateCache.Prune(nowUtc);
            }
        }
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
        if (!target.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) && !target.EndsWith(".ocx", StringComparison.OrdinalIgnoreCase)) // also .ocx 
            return;
        

        _fileCreateCache.Upsert(new FileCreateInfo(
            TimestampUtc: fileCreate.TimestampUtc,
            ProcessGuid: fileCreate.ProcessGuid,
            ProcessId: fileCreate.ProcessId,
            Image: fileCreate.Image,
            User: null,
            TargetFilename: target));
    }

    private async Task OnImageLoadAsync(SysmonImageLoadEvent imageLoad, CancellationToken cancellationToken)
    {
        if (imageLoad.ProcessGuid is null)
            return;

        if (!ShouldAnalyzeModule(imageLoad.ImageLoaded, _config.ModuleExtensionsToAnalyze))
            return;

        _processCache.Touch(imageLoad.ProcessGuid.Value, imageLoad.TimestampUtc);
        _processCache.TryGet(imageLoad.ProcessGuid.Value, out var processInfo);

        var result = _analyzer.Analyze(imageLoad, processInfo, _config);
        if (result.Score < _config.MinScore)
            return;

        await _reporter.ReportAsync(result, cancellationToken);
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
}
