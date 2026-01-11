namespace SideloadDetect.Detection;

public static class PathHeuristics
{
    public static bool IsUncPath(string path) =>
        path.StartsWith(@"\\", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase);

    public static bool IsUnderDirectory(string path, string directory)
    {
        if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(directory))
            return false;

        var normalizedPath = NormalizeForPrefix(path);
        var normalizedDir = NormalizeForPrefix(directory);
        return normalizedPath.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase);
    }

    public static string NormalizeForPrefix(string path)
    {
        var trimmed = path.Trim().TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return trimmed + Path.DirectorySeparatorChar;
    }

    public static bool IsProbablyUserWritablePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;

        if (IsUncPath(path))
            return true;

        var normalized = path.Replace('/', '\\').Trim();
        if (normalized.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
            return false;

        if (normalized.StartsWith(@"C:\Users\", StringComparison.OrdinalIgnoreCase))
            return true;

        if (normalized.StartsWith(@"C:\Windows\Temp\", StringComparison.OrdinalIgnoreCase))
            return true;

        if (normalized.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase))
            return true;

        if (normalized.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase))
            return true;

        if (normalized.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase))
            return true;

        if (normalized.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase))
            return true;

        return false;
    }
}
