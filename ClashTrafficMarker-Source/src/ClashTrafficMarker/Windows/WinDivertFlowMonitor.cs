using System.Net;
using System.Runtime.InteropServices;

namespace ClashTrafficMarker.Windows;

public sealed class WinDivertFlowEvent
{
    public long NativeTimestampQpc { get; init; }
    public DateTimeOffset ObservedAtUtc { get; init; }
    public uint ProcessId { get; init; }
    public ulong EndpointId { get; init; }
    public ulong ParentEndpointId { get; init; }
    public string EventType { get; init; } = "";
    public byte Protocol { get; init; }
    public IPAddress LocalAddress { get; init; } = IPAddress.None;
    public int LocalPort { get; init; }
    public IPAddress RemoteAddress { get; init; } = IPAddress.None;
    public int RemotePort { get; init; }
}

public sealed class WinDivertFlowMonitor : IDisposable
{
    private readonly SafeWinDivertHandle _handle;
    private int _disposed;
    private int _started;

    public WinDivertFlowMonitor(uint processId)
    {
        if (processId == 0)
            throw new ArgumentOutOfRangeException(nameof(processId));

        string filter =
            $"processId == {processId} and tcp and (event == ESTABLISHED or event == DELETED)";

        _handle = WinDivertNative.Open(
            filter,
            WinDivertNative.LayerFlow,
            0,
            WinDivertNative.FlagSniff | WinDivertNative.FlagReceiveOnly);

        if (_handle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            _handle.Dispose();
            throw new System.ComponentModel.Win32Exception(
                error,
                "WinDivert FLOW 层打开失败。请检查管理员权限、驱动文件和过滤表达式。");
        }
    }

    public Task RunAsync(
        Action<WinDivertFlowEvent> onEvent,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(onEvent);

        if (Volatile.Read(ref _disposed) != 0)
            throw new ObjectDisposedException(nameof(WinDivertFlowMonitor));

        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("该监听器只能启动一次。");

        CancellationTokenRegistration registration =
            cancellationToken.Register(ShutdownReceive);

        return Task.Run(() =>
        {
            try
            {
                ReceiveLoop(onEvent, cancellationToken);
            }
            finally
            {
                registration.Dispose();
            }
        }, CancellationToken.None);
    }

    private void ReceiveLoop(
        Action<WinDivertFlowEvent> onEvent,
        CancellationToken cancellationToken)
    {
        IntPtr address = Marshal.AllocHGlobal(WinDivertNative.AddressSize);

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                if (!WinDivertNative.Recv(
                        _handle,
                        IntPtr.Zero,
                        0,
                        IntPtr.Zero,
                        address))
                {
                    int error = Marshal.GetLastPInvokeError();

                    if (cancellationToken.IsCancellationRequested ||
                        error == WinDivertNative.ErrorNoData)
                    {
                        break;
                    }

                    throw new System.ComponentModel.Win32Exception(
                        error, "接收 WinDivert FLOW 事件失败。");
                }

                WinDivertFlowEvent? flowEvent = ParseAddress(address);
                if (flowEvent is not null)
                    onEvent(flowEvent);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(address);
        }
    }

    private static WinDivertFlowEvent? ParseAddress(IntPtr address)
    {
        long timestamp = Marshal.ReadInt64(address, 0);
        ulong flags = unchecked((ulong)Marshal.ReadInt64(address, 8));
        byte layer = (byte)(flags & 0xff);
        byte eventType = (byte)((flags >> 8) & 0xff);

        if (layer != WinDivertNative.LayerFlow ||
            (eventType != WinDivertNative.EventFlowEstablished &&
             eventType != WinDivertNative.EventFlowDeleted))
        {
            return null;
        }

        // WINDIVERT_DATA_FLOW and WINDIVERT_DATA_SOCKET share this field layout.
        const int flowOffset = 16;
        ulong endpointId = unchecked((ulong)Marshal.ReadInt64(address, flowOffset));
        ulong parentEndpointId = unchecked((ulong)Marshal.ReadInt64(address, flowOffset + 8));
        uint processId = unchecked((uint)Marshal.ReadInt32(address, flowOffset + 16));

        byte[] localBytes = new byte[16];
        byte[] remoteBytes = new byte[16];
        Marshal.Copy(IntPtr.Add(address, flowOffset + 20), localBytes, 0, 16);
        Marshal.Copy(IntPtr.Add(address, flowOffset + 36), remoteBytes, 0, 16);

        int localPort = ReadHostPort(address, flowOffset + 52);
        int remotePort = ReadHostPort(address, flowOffset + 54);
        byte protocol = Marshal.ReadByte(address, flowOffset + 56);

        return new WinDivertFlowEvent
        {
            NativeTimestampQpc = timestamp,
            ObservedAtUtc = DateTimeOffset.UtcNow,
            ProcessId = processId,
            EndpointId = endpointId,
            ParentEndpointId = parentEndpointId,
            EventType = eventType == WinDivertNative.EventFlowEstablished
                ? "ESTABLISHED"
                : "DELETED",
            Protocol = protocol,
            LocalAddress = ParseFlowAddress(localBytes),
            LocalPort = localPort,
            RemoteAddress = ParseFlowAddress(remoteBytes),
            RemotePort = remotePort
        };
    }

    // WinDivert FLOW IPv4 addresses use a little-endian UINT32 followed by
    // the 0xFFFF marker and zero padding. IPv6 addresses use four host-order UINT32s.
    private static IPAddress ParseFlowAddress(byte[] rawBytes)
    {
        bool isIPv4 =
            rawBytes[4] == 0xFF &&
            rawBytes[5] == 0xFF &&
            rawBytes[6] == 0x00 &&
            rawBytes[7] == 0x00 &&
            rawBytes[8] == 0x00 &&
            rawBytes[9] == 0x00 &&
            rawBytes[10] == 0x00 &&
            rawBytes[11] == 0x00 &&
            rawBytes[12] == 0x00 &&
            rawBytes[13] == 0x00 &&
            rawBytes[14] == 0x00 &&
            rawBytes[15] == 0x00;

        if (isIPv4)
        {
            return new IPAddress(new byte[]
            {
                rawBytes[3],
                rawBytes[2],
                rawBytes[1],
                rawBytes[0]
            });
        }

        return NormalizeAddress(new IPAddress(ToNetworkAddressBytes(rawBytes)));
    }

    // WinDivert stores each IPv6 address as four UINT32 values in host byte order.
    // IPAddress(byte[]) expects network byte order, so reverse each 32-bit word.
    private static byte[] ToNetworkAddressBytes(byte[] hostBytes)
    {
        for (int i = 0; i < hostBytes.Length; i += 4)
            Array.Reverse(hostBytes, i, 4);

        return hostBytes;
    }

    // FLOW ports are UINT16 values in host byte order, not network byte order.
    private static int ReadHostPort(IntPtr address, int offset)
    {
        return unchecked((ushort)Marshal.ReadInt16(address, offset));
    }

    private static IPAddress NormalizeAddress(IPAddress address)
    {
        return address.IsIPv4MappedToIPv6
            ? address.MapToIPv4()
            : address;
    }

    private void ShutdownReceive()
    {
        if (Volatile.Read(ref _disposed) == 0 && !_handle.IsClosed)
            WinDivertNative.Shutdown(_handle, WinDivertNative.ShutdownReceive);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        if (!_handle.IsClosed && !_handle.IsInvalid)
            WinDivertNative.Shutdown(_handle, WinDivertNative.ShutdownReceive);

        _handle.Dispose();
    }
}
