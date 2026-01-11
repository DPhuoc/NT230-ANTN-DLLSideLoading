using System.Collections.Concurrent;

namespace SideloadDetect.Detection;

public sealed class SignatureCache
{
    private readonly ConcurrentDictionary<string, CacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);

    public SignatureInfo GetOrAdd(string path, bool verify)
    {
        try
        {
            var lastWrite = File.Exists(path) ? File.GetLastWriteTimeUtc(path) : DateTime.MinValue;
            var key = Path.GetFullPath(path);
            if (_cache.TryGetValue(key, out var cached) && cached.LastWriteTimeUtc == lastWrite)
                return cached.Signature;

            var signature = verify
                ? AuthenticodeVerifier.GetSignature(path)
                : new SignatureInfo(IsSigned: null, IsTrusted: null, Publisher: null, Status: "VerificationDisabled");

            _cache[key] = new CacheEntry(lastWrite, signature);
            return signature;
        }
        catch
        {
            return new SignatureInfo(IsSigned: null, IsTrusted: null, Publisher: null, Status: "SignatureCheckError");
        }
    }

    private sealed record CacheEntry(DateTime LastWriteTimeUtc, SignatureInfo Signature);
}

public sealed record SignatureInfo(bool? IsSigned, bool? IsTrusted, string? Publisher, string Status);
