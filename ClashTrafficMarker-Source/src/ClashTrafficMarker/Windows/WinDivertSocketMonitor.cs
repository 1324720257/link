using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;

namespace ClashTrafficMarker.Windows;

public sealed class WinDivertSocketEvent
{
    public long NativeTimestampQpc { get; init; }
    public DateTimeOffset CapturedAtUtc { get; init; }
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

public sealed class WinDivertSocketMonitor : IDisposable
{
    private readonly SafeWinDivertHandle _handle;
    private int _disposed;
    private int _started;

    public WinDivertSocketMonitor(uint processId)
    {
        if (processId == 0)
            throw new ArgumentOutOfRangeException(nameof(processId));

        string filter =
            $"processId == {processId} and tcp and (event == CONNECT or event == CLOSE)";

        _handle = WinDivertNative.Open(
            filter,
            WinDivertNative.LayerSocket,
            0,
            WinDivertNative.FlagSniff | WinDivertNative.FlagReceiveOnly);

        if (_handle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            _handle.Dispose();
            throw new System.ComponentModel.Win32Exception(
                error,
                "WinDivert SOCKET 层打开失败。请检查管理员权限、驱动文件和过滤表达式。");
        }
    }

    public Task RunAsync(
        Action<WinDivertSocketEvent> onEvent,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(onEvent);

        if (Volatile.Read(ref _disposed) != 0)
            throw new ObjectDisposedException(nameof(WinDivertSocketMonitor));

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
        Action<WinDivertSocketEvent> onEvent,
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
                        error, "接收 WinDivert SOCKET 事件失败。");
                }

                WinDivertSocketEvent? socketEvent = ParseAddress(address);
                if (socketEvent is not null)
                    onEvent(socketEvent);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(address);
        }
    }

    private static WinDivertSocketEvent? ParseAddress(IntPtr address)
    {
        long timestamp = Marshal.ReadInt64(address, 0);
        ulong flags = unchecked((ulong)Marshal.ReadInt64(address, 8));
        byte layer = (byte)(flags & 0xff);
        byte eventType = (byte)((flags >> 8) & 0xff);

        if (layer != WinDivertNative.LayerSocket ||
            (eventType != WinDivertNative.EventSocketConnect &&
             eventType != WinDivertNative.EventSocketClose))
        {
            return null;
        }

        // WINDIVERT_DATA_SOCKET starts at union offset 16.
        const int socketOffset = 16;
        ulong endpointId = unchecked((ulong)Marshal.ReadInt64(address, socketOffset));
        ulong parentEndpointId = unchecked((ulong)Marshal.ReadInt64(address, socketOffset + 8));
        uint processId = unchecked((uint)Marshal.ReadInt32(address, socketOffset + 16));

        byte[] localBytes = new byte[16];
        byte[] remoteBytes = new byte[16];
        Marshal.Copy(IntPtr.Add(address, socketOffset + 20), localBytes, 0, 16);
        Marshal.Copy(IntPtr.Add(address, socketOffset + 36), remoteBytes, 0, 16);

        int localPort = ReadHostPort(address, socketOffset + 52);
        int remotePort = ReadHostPort(address, socketOffset + 54);
        byte protocol = Marshal.ReadByte(address, socketOffset + 56);

        return new WinDivertSocketEvent
        {
            NativeTimestampQpc = timestamp,
            CapturedAtUtc = DateTimeOffset.UtcNow,
            ProcessId = processId,
            EndpointId = endpointId,
            ParentEndpointId = parentEndpointId,
            EventType = eventType == WinDivertNative.EventSocketConnect
                ? "CONNECT"
                : "CLOSE",
            Protocol = protocol,
            LocalAddress = ParseSocketAddress(localBytes),
            LocalPort = localPort,
            RemoteAddress = ParseSocketAddress(remoteBytes),
            RemotePort = remotePort
        };
    }

    // WinDivert SOCKET IPv4 addresses use the same packed representation as FLOW:
    // a little-endian UINT32 followed by the 0xFFFF marker and zero padding.
    private static IPAddress ParseSocketAddress(byte[] rawBytes)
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

        byte[] networkBytes = (byte[])rawBytes.Clone();
        for (int i = 0; i < networkBytes.Length; i += 4)
            Array.Reverse(networkBytes, i, 4);

        IPAddress address = new IPAddress(networkBytes);
        return address.IsIPv4MappedToIPv6
            ? address.MapToIPv4()
            : address;
    }

    // WinDivert SOCKET ports are UINT16 values in host byte order.
    private static int ReadHostPort(IntPtr address, int offset)
    {
        return unchecked((ushort)Marshal.ReadInt16(address, offset));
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

        ShutdownHandleForDispose();
        _handle.Dispose();
    }

    private void ShutdownHandleForDispose()
    {
        if (!_handle.IsClosed && !_handle.IsInvalid)
            WinDivertNative.Shutdown(_handle, WinDivertNative.ShutdownReceive);
    }
}
