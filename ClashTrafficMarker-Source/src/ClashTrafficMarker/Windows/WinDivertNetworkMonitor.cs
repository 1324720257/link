using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;

namespace ClashTrafficMarker.Windows;

public sealed class WinDivertNetworkEvent
{
    public DateTimeOffset CapturedAtUtc { get; init; }
    public long NativeTimestampQpc { get; init; }
    public IPAddress SourceAddress { get; init; } = IPAddress.None;
    public int SourcePort { get; init; }
    public IPAddress DestinationAddress { get; init; } = IPAddress.None;
    public int DestinationPort { get; init; }
    public byte TcpFlags { get; init; }
    public uint TcpSequenceNumber { get; init; }
    public int TcpHeaderLength { get; init; }
    public string TcpOptionsHex { get; init; } = "";
    public byte[] PacketBytes { get; init; } = Array.Empty<byte>();
}

public sealed class WinDivertNetworkMonitor : IDisposable
{
    private const int MaxPacketSize = 65535;

    private readonly SafeWinDivertHandle _handle;
    private int _disposed;
    private int _started;

    public WinDivertNetworkMonitor()
    {
        // Capture all outbound IPv4 initial TCP SYN packets.
        // Mihomo ownership is determined by SOCKET CONNECT/CLOSE four-tuple correlation,
        // not by a fixed destination address or port.
        const string filter =
            "outbound and ip and tcp and tcp.Syn and !tcp.Ack";

        _handle = WinDivertNative.Open(
            filter,
            WinDivertNative.LayerNetwork,
            0,
            WinDivertNative.FlagSniff);

        if (_handle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            _handle.Dispose();

            throw new System.ComponentModel.Win32Exception(
                error,
                "WinDivert NETWORK 层打开失败。请检查管理员权限、驱动文件和过滤表达式。");
        }
    }

    public Task RunAsync(
        Action<WinDivertNetworkEvent> onEvent,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(onEvent);

        if (Volatile.Read(ref _disposed) != 0)
            throw new ObjectDisposedException(nameof(WinDivertNetworkMonitor));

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
        Action<WinDivertNetworkEvent> onEvent,
        CancellationToken cancellationToken)
    {
        IntPtr packet = Marshal.AllocHGlobal(MaxPacketSize);
        IntPtr receivedLength = Marshal.AllocHGlobal(sizeof(uint));
        IntPtr address = Marshal.AllocHGlobal(WinDivertNative.AddressSize);

        long receivedPacketCount = 0;
        long parsedTcpCount = 0;
        long initialSynCount = 0;
        long parseFailureCount = 0;

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                if (!WinDivertNative.Recv(
                        _handle,
                        packet,
                        MaxPacketSize,
                        receivedLength,
                        address))
                {
                    int error = Marshal.GetLastPInvokeError();

                    if (cancellationToken.IsCancellationRequested ||
                        error == WinDivertNative.ErrorNoData)
                    {
                        break;
                    }

                    throw new System.ComponentModel.Win32Exception(
                        error,
                        "接收 WinDivert NETWORK 报文失败。");
                }

                uint length = unchecked((uint)Marshal.ReadInt32(receivedLength));

                if (length == 0 || length > MaxPacketSize)
                    continue;

                receivedPacketCount++;

                byte[] packetBytes = new byte[(int)length];
                Marshal.Copy(packet, packetBytes, 0, (int)length);

                bool isInitialSyn;
                WinDivertNetworkEvent? networkEvent;
                bool parsedTcp = TryParseIPv4Tcp(
                    packetBytes,
                    Marshal.ReadInt64(address, 0),
                    out networkEvent,
                    out isInitialSyn);

                if (parsedTcp)
                {
                    parsedTcpCount++;

                    if (isInitialSyn && networkEvent is not null)
                    {
                        initialSynCount++;
                        onEvent(networkEvent);
                    }
                }
                else
                {
                    parseFailureCount++;
                }

                if ((receivedPacketCount % 256) == 0)
                {
                    Console.WriteLine(
                        $"NETWORK_DIAG packets={receivedPacketCount} " +
                        $"parsedTcp={parsedTcpCount} initialSyn={initialSynCount} " +
                        $"parseFailure={parseFailureCount}");
                }
            }
        }
        finally
        {
            Console.WriteLine(
                $"NETWORK_DIAG_FINAL packets={receivedPacketCount} " +
                $"parsedTcp={parsedTcpCount} initialSyn={initialSynCount} " +
                $"parseFailure={parseFailureCount}");

            Marshal.FreeHGlobal(packet);
            Marshal.FreeHGlobal(receivedLength);
            Marshal.FreeHGlobal(address);
        }
    }

    private static bool TryParseIPv4Tcp(
        byte[] packet,
        long timestampQpc,
        out WinDivertNetworkEvent? networkEvent,
        out bool isInitialSyn)
    {
        networkEvent = null;
        isInitialSyn = false;

        if (packet.Length < 40)
            return false;

        if ((packet[0] >> 4) != 4)
            return false;

        int ipHeaderLength = (packet[0] & 0x0F) * 4;
        if (ipHeaderLength < 20 || packet.Length < ipHeaderLength + 20)
            return false;

        if (packet[9] != 6)
            return false;

        int totalLength = BinaryPrimitives.ReadUInt16BigEndian(
            packet.AsSpan(2, 2));

        if (totalLength < ipHeaderLength + 20 ||
            totalLength > packet.Length)
        {
            return false;
        }

        ushort fragment = BinaryPrimitives.ReadUInt16BigEndian(
            packet.AsSpan(6, 2));

        if ((fragment & 0x1FFF) != 0)
            return false;

        int tcpOffset = ipHeaderLength;
        int tcpHeaderLength = (packet[tcpOffset + 12] >> 4) * 4;

        if (tcpHeaderLength < 20 ||
            totalLength < tcpOffset + tcpHeaderLength)
        {
            return false;
        }

        byte tcpFlags = packet[tcpOffset + 13];
        bool syn = (tcpFlags & 0x02) != 0;
        bool ack = (tcpFlags & 0x10) != 0;

        if (!syn || ack)
            return true;

        isInitialSyn = true;

        int optionsLength = tcpHeaderLength - 20;
        string optionsHex = optionsLength > 0
            ? Convert.ToHexString(
                packet.AsSpan(tcpOffset + 20, optionsLength))
            : "";

        networkEvent = new WinDivertNetworkEvent
        {
            CapturedAtUtc = DateTimeOffset.UtcNow,
            NativeTimestampQpc = timestampQpc,
            SourceAddress = new IPAddress(packet.AsSpan(12, 4)),
            SourcePort = BinaryPrimitives.ReadUInt16BigEndian(
                packet.AsSpan(tcpOffset, 2)),
            DestinationAddress = new IPAddress(packet.AsSpan(16, 4)),
            DestinationPort = BinaryPrimitives.ReadUInt16BigEndian(
                packet.AsSpan(tcpOffset + 2, 2)),
            TcpFlags = tcpFlags,
            TcpSequenceNumber = BinaryPrimitives.ReadUInt32BigEndian(
                packet.AsSpan(tcpOffset + 4, 4)),
            TcpHeaderLength = tcpHeaderLength,
            TcpOptionsHex = optionsHex,
            PacketBytes = packet.ToArray()
        };

        return true;
    }

    private void ShutdownReceive()
    {
        if (Volatile.Read(ref _disposed) == 0 && !_handle.IsClosed)
            WinDivertNative.Shutdown(
                _handle,
                WinDivertNative.ShutdownReceive);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        if (!_handle.IsClosed && !_handle.IsInvalid)
            WinDivertNative.Shutdown(
                _handle,
                WinDivertNative.ShutdownReceive);

        _handle.Dispose();
    }
}
