namespace SideloadDetect.Sysmon;

public interface ISysmonEvent
{
    int EventId { get; }
    DateTimeOffset TimestampUtc { get; }
    IReadOnlyDictionary<string, string> Data { get; }
}

public sealed record SysmonUnknownEvent(int EventId, DateTimeOffset TimestampUtc, IReadOnlyDictionary<string, string> Data) : ISysmonEvent;

public sealed record SysmonProcessCreateEvent(
    DateTimeOffset TimestampUtc,
    Guid? ProcessGuid,
    int? ProcessId,
    string? Image,
    string? CommandLine,
    string? CurrentDirectory,
    string? User,
    string? IntegrityLevel,
    string? ParentImage,
    string? ParentCommandLine,
    IReadOnlyDictionary<string, string> Data) : ISysmonEvent
{
    public int EventId => 1;

    public static SysmonProcessCreateEvent From(DateTimeOffset timestampUtc, IReadOnlyDictionary<string, string> data)
    {
        return new SysmonProcessCreateEvent(
            timestampUtc,
            ProcessGuid: DataParse.TryGuid(data, "ProcessGuid"),
            ProcessId: DataParse.TryInt(data, "ProcessId"),
            Image: DataParse.TryString(data, "Image"),
            CommandLine: DataParse.TryString(data, "CommandLine"),
            CurrentDirectory: DataParse.TryString(data, "CurrentDirectory"),
            User: DataParse.TryString(data, "User"),
            IntegrityLevel: DataParse.TryString(data, "IntegrityLevel"),
            ParentImage: DataParse.TryString(data, "ParentImage"),
            ParentCommandLine: DataParse.TryString(data, "ParentCommandLine"),
            Data: data);
    }
}

public sealed record SysmonImageLoadEvent(
    DateTimeOffset TimestampUtc,
    Guid? ProcessGuid,
    int? ProcessId,
    string? Image,
    string? ImageLoaded,
    string? Hashes,
    bool? Signed,
    string? Signature,
    string? SignatureStatus,
    IReadOnlyDictionary<string, string> Data) : ISysmonEvent
{
    public int EventId => 7;

    public static SysmonImageLoadEvent From(DateTimeOffset timestampUtc, IReadOnlyDictionary<string, string> data)
    {
        return new SysmonImageLoadEvent(
            timestampUtc,
            ProcessGuid: DataParse.TryGuid(data, "ProcessGuid"),
            ProcessId: DataParse.TryInt(data, "ProcessId"),
            Image: DataParse.TryString(data, "Image"),
            ImageLoaded: DataParse.TryString(data, "ImageLoaded"),
            Hashes: DataParse.TryString(data, "Hashes"),
            Signed: DataParse.TryBool(data, "Signed"),
            Signature: DataParse.TryString(data, "Signature"),
            SignatureStatus: DataParse.TryString(data, "SignatureStatus"),
            Data: data);
    }
}

public sealed record SysmonFileCreateEvent(
    DateTimeOffset TimestampUtc,
    Guid? ProcessGuid,
    int? ProcessId,
    string? Image,
    string? TargetFilename,
    DateTimeOffset? CreationUtcTime,
    IReadOnlyDictionary<string, string> Data) : ISysmonEvent
{
    public int EventId => 11;

    public static SysmonFileCreateEvent From(DateTimeOffset timestampUtc, IReadOnlyDictionary<string, string> data)
    {
        return new SysmonFileCreateEvent(
            timestampUtc,
            ProcessGuid: DataParse.TryGuid(data, "ProcessGuid"),
            ProcessId: DataParse.TryInt(data, "ProcessId"),
            Image: DataParse.TryString(data, "Image"),
            TargetFilename: DataParse.TryString(data, "TargetFilename"),
            CreationUtcTime: DataParse.TryDateTimeOffset(data, "CreationUtcTime"),
            Data: data);
    }
}

file static class DataParse
{
    public static string? TryString(IReadOnlyDictionary<string, string> data, string name) =>
        data.TryGetValue(name, out var value) && !string.IsNullOrWhiteSpace(value) ? value : null;

    public static int? TryInt(IReadOnlyDictionary<string, string> data, string name) =>
        data.TryGetValue(name, out var value) && int.TryParse(value, out var parsed) ? parsed : null;

    public static bool? TryBool(IReadOnlyDictionary<string, string> data, string name) =>
        data.TryGetValue(name, out var value) && bool.TryParse(value, out var parsed) ? parsed : null;

    public static Guid? TryGuid(IReadOnlyDictionary<string, string> data, string name) =>
        data.TryGetValue(name, out var value) && Guid.TryParse(value, out var parsed) ? parsed : null;

    public static DateTimeOffset? TryDateTimeOffset(IReadOnlyDictionary<string, string> data, string name)
    {
        if (!data.TryGetValue(name, out var value) || string.IsNullOrWhiteSpace(value))
            return null;

        if (DateTimeOffset.TryParse(value, out var parsed))
            return parsed;

        return null;
    }
}
