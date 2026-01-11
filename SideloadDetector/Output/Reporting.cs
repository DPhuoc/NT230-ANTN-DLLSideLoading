using System.Globalization;
using System.Text.Json;
using System.Windows.Forms;
using SideloadDetect.Detection;

namespace SideloadDetect.Output;

public sealed class DetectionResult
{
    public required DateTimeOffset TimestampUtc { get; init; }
    public required int Score { get; init; }
    public required string Severity { get; init; }

    public Guid? ProcessGuid { get; init; }
    public int? ProcessId { get; init; }
    public string? Image { get; init; }
    public string? CommandLine { get; init; }
    public string? ParentImage { get; init; }
    public string? User { get; init; }
    public string? IntegrityLevel { get; init; }
    public SignatureInfo? ImageSignature { get; init; }

    public string? DllPath { get; init; }
    public required SignatureInfo DllSignature { get; init; }

    public required IReadOnlyList<Finding> Findings { get; init; }
}

public sealed record Finding(string Id, int Score, string Message);

public interface IReporter : IDisposable
{
    Task ReportAsync(DetectionResult result, CancellationToken cancellationToken);
}

public static class ReporterFactory
{
    public static IReporter Create(CommandLineOptions cli, TextWriter output, TextWriter error)
    {
        var reporters = new List<IReporter>();

        IReporter primary = cli.Json
            ? new JsonlReporter(output)
            : cli.Csv
                ? new CsvReporter(output)
                : new ConsoleReporter(output);

        reporters.Add(primary);

        if (!string.IsNullOrWhiteSpace(cli.JsonOutPath))
            reporters.Add(new JsonlFileReporter(cli.JsonOutPath!, error));

        if (!string.IsNullOrWhiteSpace(cli.CsvOutPath))
            reporters.Add(new CsvFileReporter(cli.CsvOutPath!, error));

        if (cli.Popup)
            reporters.Add(new PopupReporter());

        if (reporters.Count == 1)
            return primary;

        return new CompositeReporter(reporters);
    }
}

public sealed class CompositeReporter : IReporter
{
    private readonly IReadOnlyList<IReporter> _reporters;

    public CompositeReporter(IReadOnlyList<IReporter> reporters)
    {
        _reporters = reporters;
    }

    public Task ReportAsync(DetectionResult result, CancellationToken cancellationToken)
    {
        return Task.WhenAll(_reporters.Select(r => r.ReportAsync(result, cancellationToken)));
    }

    public void Dispose()
    {
        foreach (var reporter in _reporters)
            reporter.Dispose();
    }
}

public sealed class PopupReporter : IReporter
{
    public Task ReportAsync(DetectionResult result, CancellationToken cancellationToken)
    {
        // Only show popup for High severity
        if (!string.Equals(result.Severity, "High", StringComparison.OrdinalIgnoreCase))
            return Task.CompletedTask;

        var exeName = SafeGetFileName(result.Image) ?? "unknown.exe";
        var dllName = SafeGetFileName(result.DllPath) ?? "unknown.dll";
        var topFindings = string.Join("\n", result.Findings
            .OrderByDescending(f => f.Score)
            .Take(3)
            .Select(f => $"  • {f.Id} (+{f.Score})"));

        var message = $"""
            ⚠️ DLL Sideloading Detected!

            EXE: {exeName}
            DLL: {dllName}
            Score: {result.Score}

            Top Findings:
            {topFindings}

            Full path:
            {result.Image}
            """;

        // Run on separate thread to not block event processing
        Task.Run(() =>
        {
            try
            {
                MessageBox.Show(
                    message,
                    $"SideloadDetect - High Risk Alert [{result.Score}]",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
            }
            catch
            {
                // Ignore popup failures
            }
        });

        return Task.CompletedTask;
    }

    public void Dispose() { }

    private static string? SafeGetFileName(string? path)
    {
        try { return string.IsNullOrWhiteSpace(path) ? null : Path.GetFileName(path); }
        catch { return path; }
    }
}

public sealed class ConsoleReporter : IReporter
{
    private readonly TextWriter _output;

    public ConsoleReporter(TextWriter output)
    {
        _output = output;
    }

    public Task ReportAsync(DetectionResult result, CancellationToken cancellationToken)
    {
        var exeName = SafeGetFileName(result.Image) ?? result.Image ?? "unknown.exe";
        var dllName = SafeGetFileName(result.DllPath) ?? result.DllPath ?? "unknown.dll";

        _output.WriteLine($"[{result.Severity} {result.Score}] {exeName} loaded {dllName}");
        if (!string.IsNullOrWhiteSpace(result.Image))
            _output.WriteLine($"  EXE: {result.Image}");
        if (!string.IsNullOrWhiteSpace(result.DllPath))
            _output.WriteLine($"  DLL: {result.DllPath}");

        if (result.ImageSignature is not null)
            _output.WriteLine($"  EXE Signature: Signed={result.ImageSignature.IsSigned}, Trusted={result.ImageSignature.IsTrusted}, Status={result.ImageSignature.Status}");
        _output.WriteLine($"  DLL Signature: Signed={result.DllSignature.IsSigned}, Trusted={result.DllSignature.IsTrusted}, Status={result.DllSignature.Status}");

        foreach (var finding in result.Findings.OrderByDescending(f => f.Score))
            _output.WriteLine($"  +{finding.Score} {finding.Message}");

        _output.WriteLine();
        try { _output.Flush(); } catch { }
        return Task.CompletedTask;
    }

    public void Dispose() { }

    private static string? SafeGetFileName(string? path)
    {
        try { return string.IsNullOrWhiteSpace(path) ? null : Path.GetFileName(path); }
        catch { return path; }
    }
}

public sealed class JsonlReporter : IReporter
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
    };

    private readonly TextWriter _output;

    public JsonlReporter(TextWriter output)
    {
        _output = output;
    }

    public Task ReportAsync(DetectionResult result, CancellationToken cancellationToken)
    {
        var json = JsonSerializer.Serialize(result, SerializerOptions);
        _output.WriteLine(json);
        try { _output.Flush(); } catch { }
        return Task.CompletedTask;
    }

    public void Dispose() { }
}

public sealed class JsonlFileReporter : IReporter
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
    };

    private readonly StreamWriter _writer;
    private readonly TextWriter _error;

    public JsonlFileReporter(string path, TextWriter error)
    {
        _error = error;
        _writer = new StreamWriter(new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read))
        {
            AutoFlush = true,
        };
    }

    public Task ReportAsync(DetectionResult result, CancellationToken cancellationToken)
    {
        try
        {
            var json = JsonSerializer.Serialize(result, SerializerOptions);
            _writer.WriteLine(json);
        }
        catch (Exception ex)
        {
            _error.WriteLine($"Failed to write JSON alert: {ex.Message}");
        }

        return Task.CompletedTask;
    }

    public void Dispose() => _writer.Dispose();
}

file static class CsvFormat
{
    public const string HeaderLine =
        "timestampUtc,severity,score,processGuid,processId,image,commandLine,parentImage,user,integrityLevel," +
        "exeIsSigned,exeIsTrusted,exeSigStatus,exePublisher," +
        "dllPath,dllIsSigned,dllIsTrusted,dllSigStatus,dllPublisher," +
        "findingCount,findings";

    public static string ToCsvLine(DetectionResult result)
    {
        var exeSig = result.ImageSignature;
        var dllSig = result.DllSignature;

        var findingsText = string.Join(
            " | ",
            result.Findings
                .OrderByDescending(f => f.Score)
                .Select(f => $"{f.Id}({f.Score}) {SanitizeSingleLine(f.Message)}"));

        var fields = new[]
        {
            result.TimestampUtc.ToString("O", CultureInfo.InvariantCulture),
            result.Severity,
            result.Score.ToString(CultureInfo.InvariantCulture),
            result.ProcessGuid?.ToString() ?? "",
            result.ProcessId?.ToString(CultureInfo.InvariantCulture) ?? "",
            result.Image ?? "",
            result.CommandLine ?? "",
            result.ParentImage ?? "",
            result.User ?? "",
            result.IntegrityLevel ?? "",

            BoolToLower(exeSig?.IsSigned),
            BoolToLower(exeSig?.IsTrusted),
            exeSig?.Status ?? "",
            exeSig?.Publisher ?? "",

            result.DllPath ?? "",
            BoolToLower(dllSig.IsSigned),
            BoolToLower(dllSig.IsTrusted),
            dllSig.Status ?? "",
            dllSig.Publisher ?? "",

            result.Findings.Count.ToString(CultureInfo.InvariantCulture),
            findingsText,
        };

        return string.Join(",", fields.Select(Escape));
    }

    private static string BoolToLower(bool? value) =>
        value is null ? "" : value.Value ? "true" : "false";

    private static string SanitizeSingleLine(string value) =>
        value.Replace("\r", "\\r").Replace("\n", "\\n");

    private static string Escape(string value)
    {
        var needsQuotes = value.Contains(',') || value.Contains('"') || value.Contains('\n') || value.Contains('\r');
        if (value.Contains('"'))
            value = value.Replace("\"", "\"\"");
        return needsQuotes ? $"\"{value}\"" : value;
    }
}

public sealed class CsvReporter : IReporter
{
    private readonly TextWriter _output;
    private bool _wroteHeader;

    public CsvReporter(TextWriter output)
    {
        _output = output;
    }

    public Task ReportAsync(DetectionResult result, CancellationToken cancellationToken)
    {
        if (!_wroteHeader)
        {
            _output.WriteLine(CsvFormat.HeaderLine);
            _wroteHeader = true;
        }

        _output.WriteLine(CsvFormat.ToCsvLine(result));
        try { _output.Flush(); } catch { }
        return Task.CompletedTask;
    }

    public void Dispose() { }
}

public sealed class CsvFileReporter : IReporter
{
    private readonly StreamWriter _writer;
    private readonly TextWriter _error;

    public CsvFileReporter(string path, TextWriter error)
    {
        _error = error;

        long initialLength = 0;
        try
        {
            if (File.Exists(path))
                initialLength = new FileInfo(path).Length;
        }
        catch
        {
            initialLength = 0;
        }

        _writer = new StreamWriter(new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read))
        {
            AutoFlush = true,
        };

        try
        {
            if (initialLength == 0)
                _writer.WriteLine(CsvFormat.HeaderLine);
        }
        catch (Exception ex)
        {
            _error.WriteLine($"Failed to write CSV header: {ex.Message}");
        }
    }

    public Task ReportAsync(DetectionResult result, CancellationToken cancellationToken)
    {
        try
        {
            _writer.WriteLine(CsvFormat.ToCsvLine(result));
        }
        catch (Exception ex)
        {
            _error.WriteLine($"Failed to write CSV alert: {ex.Message}");
        }

        return Task.CompletedTask;
    }

    public void Dispose() => _writer.Dispose();
}
