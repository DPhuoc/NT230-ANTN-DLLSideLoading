using System.Diagnostics.Eventing.Reader;
using System.Threading.Channels;
using SideloadDetect;
using SideloadDetect.Output;
using SideloadDetect.Sysmon;

var cli = CommandLineOptions.Parse(args);
if (cli.ShowHelp)
{
    Console.WriteLine(CommandLineOptions.HelpText);
    return;
}

var config = DetectorConfig.Load(cli.ConfigPath, Console.Error);
cli.ApplyOverrides(config);

try
{
    if (cli.Scan)
    {
        // Scan mode: read all existing events, print report, exit
        var scanner = new Scanner(config, Console.Out, Console.Error);
        scanner.Run(cli.ScanHours);
    }
    else
    {
        // Runtime mode: watch events in real-time
        using var reporter = ReporterFactory.Create(cli, Console.Out, Console.Error);

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        var channel = Channel.CreateBounded<string>(new BoundedChannelOptions(config.ChannelCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.DropOldest,
        });

        var eventIds = config.MonitorFileCreateEvents ? new[] { 1, 7, 11 } : new[] { 1, 7 };

        using var watcher = new SysmonEventLogWatcher(
            logName: config.SysmonLogName,
            readExistingEvents: config.ReadExistingEvents,
            eventIds: eventIds,
            sink: channel.Writer,
            log: Console.Error);

        watcher.Start();

        Console.Error.WriteLine($"Watching `{config.SysmonLogName}` for Sysmon Event IDs {string.Join(", ", eventIds)} (Ctrl+C to stop)...");
        try { Console.Error.Flush(); } catch { }

        var detector = new Detector(config, reporter, Console.Error);
        await detector.RunAsync(channel.Reader, cts.Token);
    }
}
catch (UnauthorizedAccessException ex)
{
    Console.Error.WriteLine("ERROR: Access denied reading the Sysmon event log. Run as admin or add your user to the \"Event Log Readers\" group.");
    Console.Error.WriteLine(ex.Message);
}
catch (EventLogNotFoundException ex)
{
    Console.Error.WriteLine($"ERROR: Event log not found: `{config.SysmonLogName}`. Is Sysmon installed?");
    Console.Error.WriteLine(ex.Message);
}
catch (OperationCanceledException)
{
    // Ctrl+C
}
