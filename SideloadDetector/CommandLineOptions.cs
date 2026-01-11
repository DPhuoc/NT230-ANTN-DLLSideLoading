namespace SideloadDetect;

public sealed class CommandLineOptions
{
    public bool ShowHelp { get; private set; }
    public string? ConfigPath { get; private set; }
    public bool Json { get; private set; }
    public string? JsonOutPath { get; private set; }
    public bool Csv { get; private set; }
    public string? CsvOutPath { get; private set; }
    public int? MinScore { get; private set; }
    public bool? ReadExistingEvents { get; private set; }
    public bool Scan { get; private set; }
    public int? ScanHours { get; private set; }
    public bool Popup { get; private set; }
    public bool? VerifySignatures { get; private set; }
    public int? RecentWriteWindowMinutes { get; private set; }
    public int? ProcessCacheTtlMinutes { get; private set; }
    public int? ChannelCapacity { get; private set; }
    public string? SysmonLogName { get; private set; }

    public static string HelpText =>
        """
        SideloadDetect - realtime Sysmon-based DLL sideloading detector

        Usage:
          SideloadDetect [options]

        Modes:
          (default)                          Runtime mode - watch events in real-time
          --scan                             Scan mode - read all existing events, print report, exit
          --scan-hours <n>                   Limit scan to last N hours (optional)

        Options:
          --config <path>                    JSON config file
          --min-score <n>                    Alert threshold (default: 60)
          --read-existing                    Also read existing events on startup (runtime mode)
          --sysmon-log <name>                Sysmon log name (default: Microsoft-Windows-Sysmon/Operational)
          --recent-write-minutes <n>         "Recently written" window (default: 30)
          --process-cache-ttl-minutes <n>    Process cache TTL (default: 240)
          --channel-capacity <n>             In-memory queue size (default: 8192)
          --no-verify-signatures             Disable Authenticode checks (faster, less accurate)
          --json                             Emit JSON to stdout
          --json-out <path>                  Also write JSONL alerts to file
          --csv                              Emit CSV to stdout
          --csv-out <path>                   Also write CSV alerts to file
          --popup                            Show Windows popup alert on High severity (runtime mode)
          -h, --help                         Show help

        Examples:
          SideloadDetect                     Runtime mode (Ctrl+C to stop)
          SideloadDetect --scan              Scan all existing Sysmon events
          SideloadDetect --scan --scan-hours 24   Scan last 24 hours only
        """;

    public static CommandLineOptions Parse(string[] args)
    {
        var options = new CommandLineOptions();
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            switch (arg)
            {
                case "-h":
                case "--help":
                    options.ShowHelp = true;
                    return options;

                case "--config":
                    options.ConfigPath = ReadValue(args, ref i, "--config");
                    break;

                case "--min-score":
                    options.MinScore = ReadInt(args, ref i, "--min-score");
                    break;

                case "--read-existing":
                    options.ReadExistingEvents = true;
                    break;

                case "--sysmon-log":
                    options.SysmonLogName = ReadValue(args, ref i, "--sysmon-log");
                    break;

                case "--recent-write-minutes":
                    options.RecentWriteWindowMinutes = ReadInt(args, ref i, "--recent-write-minutes");
                    break;

                case "--process-cache-ttl-minutes":
                    options.ProcessCacheTtlMinutes = ReadInt(args, ref i, "--process-cache-ttl-minutes");
                    break;

                case "--channel-capacity":
                    options.ChannelCapacity = ReadInt(args, ref i, "--channel-capacity");
                    break;

                case "--no-verify-signatures":
                    options.VerifySignatures = false;
                    break;

                case "--json":
                    options.Json = true;
                    break;

                case "--json-out":
                    options.JsonOutPath = ReadValue(args, ref i, "--json-out");
                    break;

                case "--csv":
                    options.Csv = true;
                    break;

                case "--csv-out":
                    options.CsvOutPath = ReadValue(args, ref i, "--csv-out");
                    break;

                case "--scan":
                    options.Scan = true;
                    break;

                case "--scan-hours":
                    options.ScanHours = ReadInt(args, ref i, "--scan-hours");
                    break;

                case "--popup":
                    options.Popup = true;
                    break;

                default:
                    throw new ArgumentException($"Unknown argument: {arg}");
            }
        }

        if (options.Json && options.Csv)
            throw new ArgumentException("Choose only one stdout format: --json or --csv.");

        return options;
    }

    public void ApplyOverrides(DetectorConfig config)
    {
        if (MinScore is { } minScore)
            config.MinScore = minScore;
        if (ReadExistingEvents is { } readExistingEvents)
            config.ReadExistingEvents = readExistingEvents;
        if (VerifySignatures is { } verifySignatures)
            config.VerifySignatures = verifySignatures;
        if (RecentWriteWindowMinutes is { } recentWriteWindowMinutes)
            config.RecentWriteWindowMinutes = recentWriteWindowMinutes;
        if (ProcessCacheTtlMinutes is { } processCacheTtlMinutes)
            config.ProcessCacheTtlMinutes = processCacheTtlMinutes;
        if (ChannelCapacity is { } channelCapacity)
            config.ChannelCapacity = channelCapacity;
        if (!string.IsNullOrWhiteSpace(SysmonLogName))
            config.SysmonLogName = SysmonLogName!;
    }

    private static string ReadValue(string[] args, ref int i, string name)
    {
        if (i + 1 >= args.Length)
            throw new ArgumentException($"Missing value for {name}");
        i++;
        return args[i];
    }

    private static int ReadInt(string[] args, ref int i, string name)
    {
        var value = ReadValue(args, ref i, name);
        if (!int.TryParse(value, out var parsed))
            throw new ArgumentException($"Invalid integer for {name}: {value}");
        return parsed;
    }
}
