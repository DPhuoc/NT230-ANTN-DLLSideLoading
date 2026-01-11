using System.Collections.Concurrent;
using System.Security.AccessControl;
using System.Security.Principal;

namespace SideloadDetect.Detection;

public sealed class DirectoryWriteabilityCache
{
    private readonly ConcurrentDictionary<string, bool> _cache = new(StringComparer.OrdinalIgnoreCase);

    public bool IsWritableByCurrentUser(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
            return false;

        var full = directoryPath;
        try { full = Path.GetFullPath(directoryPath); } catch { }

        return _cache.GetOrAdd(full, Evaluate);
    }

    private static bool Evaluate(string directoryPath)
    {
        try
        {
            if (!Directory.Exists(directoryPath))
                return false;

            var security = new DirectoryInfo(directoryPath).GetAccessControl();
            var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));

            using var identity = WindowsIdentity.GetCurrent();
            var sids = new HashSet<SecurityIdentifier>();
            if (identity.User is not null)
                sids.Add(identity.User);

            if (identity.Groups is not null)
            {
                foreach (var group in identity.Groups)
                {
                    if (group is SecurityIdentifier sid)
                        sids.Add(sid);
                }
            }

            var writeMask =
                FileSystemRights.WriteData |
                FileSystemRights.CreateFiles |
                FileSystemRights.AppendData |
                FileSystemRights.Write |
                FileSystemRights.Modify |
                FileSystemRights.FullControl;

            var allowed = false;
            foreach (FileSystemAccessRule rule in rules)
            {
                if (rule.IdentityReference is not SecurityIdentifier sid)
                    continue;

                if (!sids.Contains(sid))
                    continue;

                if ((rule.FileSystemRights & writeMask) == 0)
                    continue;

                if (rule.AccessControlType == AccessControlType.Deny)
                    return false;

                if (rule.AccessControlType == AccessControlType.Allow)
                    allowed = true;
            }

            return allowed;
        }
        catch
        {
            return false;
        }
    }
}
