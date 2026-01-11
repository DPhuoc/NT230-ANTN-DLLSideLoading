using System.Collections.Concurrent;

namespace SideloadDetect.Detection;

public sealed class ProcessCache
{
    private readonly ConcurrentDictionary<Guid, ProcessInfo> _cache = new();
    private readonly TimeSpan _ttl;

    public ProcessCache(TimeSpan ttl)
    {
        _ttl = ttl;
    }

    public void Upsert(ProcessInfo info)
    {
        _cache.AddOrUpdate(
            info.ProcessGuid,
            info,
            (_, existing) =>
            {
                existing.ProcessId = info.ProcessId;
                existing.Image = info.Image;
                existing.CommandLine = info.CommandLine;
                existing.CurrentDirectory = info.CurrentDirectory;
                existing.User = info.User;
                existing.IntegrityLevel = info.IntegrityLevel;
                existing.ParentImage = info.ParentImage;
                existing.ParentCommandLine = info.ParentCommandLine;
                existing.StartTimeUtc ??= info.StartTimeUtc;
                existing.LastSeenUtc = info.LastSeenUtc;
                existing.Signature ??= info.Signature;
                return existing;
            });
    }

    public bool TryGet(Guid processGuid, out ProcessInfo? info) => _cache.TryGetValue(processGuid, out info);

    public void Touch(Guid processGuid, DateTimeOffset seenUtc)
    {
        if (_cache.TryGetValue(processGuid, out var info))
            info.LastSeenUtc = seenUtc;
    }

    public void Prune(DateTimeOffset nowUtc)
    {
        foreach (var (guid, info) in _cache)
        {
            if (nowUtc - info.LastSeenUtc <= _ttl)
                continue;

            _cache.TryRemove(guid, out _);
        }
    }
}

public sealed class ProcessInfo
{
    public required Guid ProcessGuid { get; init; }
    public int? ProcessId { get; set; }
    public string? Image { get; set; }
    public string? CommandLine { get; set; }
    public string? CurrentDirectory { get; set; }
    public string? User { get; set; }
    public string? IntegrityLevel { get; set; }
    public string? ParentImage { get; set; }
    public string? ParentCommandLine { get; set; }
    public DateTimeOffset? StartTimeUtc { get; set; }
    public DateTimeOffset LastSeenUtc { get; set; }
    public SignatureInfo? Signature { get; set; }
}
