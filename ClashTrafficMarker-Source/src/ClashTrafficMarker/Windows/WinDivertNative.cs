using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace ClashTrafficMarker.Windows;

internal static class WinDivertNative
{
    internal const byte LayerNetwork = 0;
    internal const byte LayerFlow = 2;
    internal const byte LayerSocket = 3;
    internal const byte EventFlowEstablished = 1;
    internal const byte EventFlowDeleted = 2;
    internal const byte EventSocketConnect = 4;
    internal const byte EventSocketClose = 7;
    internal const uint FlagSniff = 0x0001;
    internal const uint FlagReceiveOnly = 0x0004;
    internal const uint ShutdownReceive = 0x0001;
    internal const int AddressSize = 80;
    internal const int ErrorNoData = 232;

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertOpen",
        ExactSpelling = true, CharSet = CharSet.Ansi, SetLastError = true)]
    internal static extern SafeWinDivertHandle Open(
        [MarshalAs(UnmanagedType.LPStr)] string filter,
        byte layer,
        short priority,
        ulong flags);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertRecv",
        ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool Recv(
        SafeWinDivertHandle handle,
        IntPtr packet,
        uint packetLength,
        IntPtr receivedLength,
        IntPtr address);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertShutdown",
        ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool Shutdown(
        SafeWinDivertHandle handle,
        uint how);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertClose",
        ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool Close(IntPtr handle);

    internal static Win32Exception LastError(string operation)
    {
        return new Win32Exception(
            Marshal.GetLastPInvokeError(),
            operation);
    }
}

internal sealed class SafeWinDivertHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeWinDivertHandle() : base(true)
    {
    }

    protected override bool ReleaseHandle()
    {
        return WinDivertNative.Close(handle);
    }
}
