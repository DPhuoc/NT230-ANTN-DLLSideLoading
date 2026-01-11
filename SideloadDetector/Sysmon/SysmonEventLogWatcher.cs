using System.Diagnostics.Eventing.Reader;
using System.Threading.Channels;

namespace SideloadDetect.Sysmon;

public sealed class SysmonEventLogWatcher : IDisposable
{
    private readonly ChannelWriter<string> _sink;
    private readonly TextWriter _log;
    private readonly EventLogWatcher _watcher;

    public SysmonEventLogWatcher(string logName, bool readExistingEvents, int[] eventIds, ChannelWriter<string> sink, TextWriter log)
    {
        _sink = sink;
        _log = log;

        _ = EventLogSession.GlobalSession.GetLogInformation(logName, PathType.LogName);

        var query = new EventLogQuery(logName, PathType.LogName, BuildXPath(eventIds));
        _watcher = new EventLogWatcher(query, bookmark: null, readExistingEvents);
        _watcher.EventRecordWritten += OnEventRecordWritten;
    }

    public void Start() => _watcher.Enabled = true;

    private void OnEventRecordWritten(object? sender, EventRecordWrittenEventArgs e)
    {
        if (e.EventException is not null)
        {
            _log.WriteLine($"Sysmon watch error: {e.EventException.Message}");
            return;
        }

        if (e.EventRecord is not EventRecord record)
            return;

        using (record)
        {
            try
            {
                var xml = record.ToXml();
                _sink.TryWrite(xml);
            }
            catch (Exception ex)
            {
                _log.WriteLine($"Failed to read Sysmon event record: {ex.Message}");
            }
        }
    }

    private static string BuildXPath(int[] eventIds)
    {
        if (eventIds.Length == 0)
            throw new ArgumentException("eventIds cannot be empty.");

        if (eventIds.Length == 1)
            return $"*[System[(EventID={eventIds[0]})]]";

        var parts = eventIds.Select(id => $"EventID={id}");
        return $"*[System[({string.Join(" or ", parts)})]]";
    }

    public void Dispose()
    {
        _watcher.EventRecordWritten -= OnEventRecordWritten;
        _watcher.Dispose();
    }
}
