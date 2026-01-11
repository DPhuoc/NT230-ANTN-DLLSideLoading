using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text;

namespace SideloadDetect.Detection;

public sealed class FileCreateCache
{
    private readonly ConcurrentDictionary<string, FileCreateInfo> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly TimeSpan _ttl;

    public FileCreateCache(TimeSpan ttl)
    {
        _ttl = ttl;
    }

    public void Upsert(FileCreateInfo info)
    {
        foreach (var key in GetCandidateKeys(info.TargetFilename))
            _cache[key] = info;
    }

    public bool TryGet(string path, out FileCreateInfo? info)
    {
        foreach (var key in GetCandidateKeys(path))
        {
            if (_cache.TryGetValue(key, out info))
                return true;
        }

        info = null;
        return false;
    }

    public void Prune(DateTimeOffset nowUtc)
    {
        foreach (var (path, info) in _cache)
        {
            if (nowUtc - info.TimestampUtc <= _ttl)
                continue;
            _cache.TryRemove(path, out _);
        }
    }

    private static IEnumerable<string> GetCandidateKeys(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            yield break;

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Local iterator helper.
        IEnumerable<string> Build()
        {
            var full = GetFullPathSafe(path);
            if (seen.Add(full))
                yield return full;

            var longPath = TryGetLongPathName(full);
            if (!string.IsNullOrWhiteSpace(longPath) && seen.Add(longPath))
                yield return longPath!;

            var baseForShort = longPath ?? full;
            var shortPath = TryGetShortPathName(baseForShort);
            if (!string.IsNullOrWhiteSpace(shortPath) && seen.Add(shortPath))
                yield return shortPath!;
        }

        foreach (var key in Build())
            yield return key;
    }

    private static string GetFullPathSafe(string path)
    {
        try { return Path.GetFullPath(path); }
        catch { return path; }
    }

    private static string? TryGetLongPathName(string path)
    {
        try
        {
            // GetLongPathName requires the path to exist; it's best-effort to normalize 8.3 paths.
            var sb = new StringBuilder(512);
            var result = GetLongPathNameW(path, sb, (uint)sb.Capacity);
            if (result == 0)
                return null;

            if (result < sb.Capacity)
                return sb.ToString();

            sb.Capacity = (int)result + 1;
            result = GetLongPathNameW(path, sb, (uint)sb.Capacity);
            return result == 0 ? null : sb.ToString();
        }
        catch
        {
            return null;
        }
    }

    private static string? TryGetShortPathName(string path)
    {
        try
        {
            var sb = new StringBuilder(512);
            var result = GetShortPathNameW(path, sb, (uint)sb.Capacity);
            if (result == 0)
                return null;

            if (result < sb.Capacity)
                return sb.ToString();

            sb.Capacity = (int)result + 1;
            result = GetShortPathNameW(path, sb, (uint)sb.Capacity);
            return result == 0 ? null : sb.ToString();
        }
        catch
        {
            return null;
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetLongPathNameW(string lpszShortPath, StringBuilder lpszLongPath, uint cchBuffer);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetShortPathNameW(string lpszLongPath, StringBuilder lpszShortPath, uint cchBuffer);
}

public sealed record FileCreateInfo(
    DateTimeOffset TimestampUtc,
    Guid? ProcessGuid,
    int? ProcessId,
    string? Image,
    string? User,
    string TargetFilename);
