using System.Globalization;
using System.Xml.Linq;

namespace SideloadDetect.Sysmon;

public static class SysmonEventParser
{
    private static readonly XNamespace EventNs = "http://schemas.microsoft.com/win/2004/08/events/event";

    public static bool TryParse(string xml, out ISysmonEvent parsed, out string? error)
    {
        parsed = default!;
        error = null;

        try
        {
            var doc = XDocument.Parse(xml);
            var root = doc.Root;
            if (root is null)
            {
                error = "Missing XML root.";
                return false;
            }

            var system = root.Element(EventNs + "System");
            var eventIdStr = system?.Element(EventNs + "EventID")?.Value;
            if (!int.TryParse(eventIdStr, out var eventId))
            {
                error = $"Invalid EventID: {eventIdStr}";
                return false;
            }

            var systemTimeStr = system?.Element(EventNs + "TimeCreated")?.Attribute("SystemTime")?.Value;
            DateTimeOffset? systemTime = null;
            if (!string.IsNullOrWhiteSpace(systemTimeStr) &&
                DateTimeOffset.TryParse(systemTimeStr, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsedSystemTime))
            {
                systemTime = parsedSystemTime;
            }

            var data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var eventData = root.Element(EventNs + "EventData");
            if (eventData is not null)
            {
                foreach (var el in eventData.Elements(EventNs + "Data"))
                {
                    var name = el.Attribute("Name")?.Value;
                    if (string.IsNullOrWhiteSpace(name))
                        continue;
                    data[name] = el.Value;
                }
            }

            var timestampUtc = systemTime ?? DateTimeOffset.UtcNow;
            if (data.TryGetValue("UtcTime", out var utcTimeStr) &&
                DateTimeOffset.TryParse(utcTimeStr, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var utcTime))
            {
                timestampUtc = utcTime;
            }

            parsed = eventId switch
            {
                1 => SysmonProcessCreateEvent.From(timestampUtc, data),
                7 => SysmonImageLoadEvent.From(timestampUtc, data),
                11 => SysmonFileCreateEvent.From(timestampUtc, data),
                _ => new SysmonUnknownEvent(eventId, timestampUtc, data),
            };

            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }
}
