using System.Runtime.InteropServices;

namespace SideloadDetect.Detection;

public static class WinTrustNative
{
    private static readonly Guid ActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public enum WinVerifyTrustResult : uint
    {
        Success = 0x00000000,
        NoSignature = 0x800B0100,
        ExplicitDistrust = 0x800B0111,
        SubjectNotTrusted = 0x800B0004,
        SubjectIssuerNotTrusted = 0x800B0001,
        ProviderUnknown = 0x800B0002,
        ActionUnknown = 0x800B0003,
        BadDigest = 0x80096010,
        UnknownError = 0xFFFFFFFF,
    }

    public static WinVerifyTrustResult VerifyEmbeddedSignature(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            return WinVerifyTrustResult.UnknownError;

        IntPtr filePathPtr = IntPtr.Zero;
        IntPtr fileInfoPtr = IntPtr.Zero;

        try
        {
            filePathPtr = Marshal.StringToCoTaskMemUni(filePath);

            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = filePathPtr,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero,
            };

            fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, fDeleteOld: false);

            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                pPolicyCallbackData = IntPtr.Zero,
                pSIPClientData = IntPtr.Zero,
                dwUIChoice = UIChoice.None,
                fdwRevocationChecks = RevocationChecks.None,
                dwUnionChoice = UnionChoice.File,
                pFile = fileInfoPtr,
                dwStateAction = StateAction.Ignore,
                hWVTStateData = IntPtr.Zero,
                pwszURLReference = IntPtr.Zero,
                dwProvFlags = ProvFlags.CacheOnlyUrlRetrieval,
                dwUIContext = UIContext.Execute,
            };

            var result = WinVerifyTrust(IntPtr.Zero, ActionGenericVerifyV2, ref data);
            if (Enum.IsDefined(typeof(WinVerifyTrustResult), result))
                return (WinVerifyTrustResult)result;

            return result == 0 ? WinVerifyTrustResult.Success : WinVerifyTrustResult.UnknownError;
        }
        finally
        {
            if (fileInfoPtr != IntPtr.Zero)
                Marshal.FreeCoTaskMem(fileInfoPtr);
            if (filePathPtr != IntPtr.Zero)
                Marshal.FreeCoTaskMem(filePathPtr);
        }
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint WinVerifyTrust(IntPtr hWnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    private enum UIChoice : uint
    {
        None = 2,
    }

    private enum RevocationChecks : uint
    {
        None = 0,
    }

    private enum UnionChoice : uint
    {
        File = 1,
    }

    private enum StateAction : uint
    {
        Ignore = 0,
    }

    [Flags]
    private enum ProvFlags : uint
    {
        CacheOnlyUrlRetrieval = 0x00000008,
    }

    private enum UIContext : uint
    {
        Execute = 0,
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public UIChoice dwUIChoice;
        public RevocationChecks fdwRevocationChecks;
        public UnionChoice dwUnionChoice;
        public IntPtr pFile;
        public StateAction dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public ProvFlags dwProvFlags;
        public UIContext dwUIContext;
    }
}
