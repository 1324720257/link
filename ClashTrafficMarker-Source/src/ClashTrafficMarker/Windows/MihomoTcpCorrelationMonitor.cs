using System.Net;

namespace ClashTrafficMarker.Windows;

public sealed class MihomoTcpCorrelationMonitor : IDisposable
{
    private static readonly TimeSpan EntryLifetime = TimeSpan.FromMinutes(2);
    private const int MaxEntries = 8192;

    private readonly uint _processId;
    private readonly bool _markerPreview;
    private readonly WinDivertSocketMonitor _socketMonitor;
    private readonly WinDivertFlowMonitor _flowMonitor;
    private readonly WinDivertNetworkMonitor _networkMonitor;
    private readonly object _gate = new();
    private readonly Dictionary<TcpFlowKey, DateTimeOffset> _socketConnections = new();
    private readonly Dictionary<TcpFlowKey, long> _socketConnectionQpc = new();
    private readonly Dictionary<TcpFlowKey, DateTimeOffset> _flowConnections = new();
    private readonly Dictionary<TcpFlowKey, WinDivertNetworkEvent> _pendingSyns = new();
    private int _disposed;

    public MihomoTcpCorrelationMonitor(uint processId, bool markerPreview = false)
    {
        if (processId == 0)
            throw new ArgumentOutOfRangeException(nameof(processId));

        _processId = processId;
        _markerPreview = markerPreview;
        _socketMonitor = new WinDivertSocketMonitor(processId);
        _flowMonitor = new WinDivertFlowMonitor(processId);

        try
        {
            _networkMonitor = new WinDivertNetworkMonitor();
        }
        catch
        {
            _flowMonitor.Dispose();
            _socketMonitor.Dispose();
            throw;
        }
    }

    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
            throw new ObjectDisposedException(nameof(MihomoTcpCorrelationMonitor));

        Task socketTask = _socketMonitor.RunAsync(HandleSocketEvent, cancellationToken);
        Task flowTask = _flowMonitor.RunAsync(HandleFlowEvent, cancellationToken);
        Task networkTask = _networkMonitor.RunAsync(HandleNetworkEvent, cancellationToken);

        await Task.WhenAll(socketTask, flowTask, networkTask).ConfigureAwait(false);
    }

    private void HandleSocketEvent(WinDivertSocketEvent socketEvent)
    {
        if (socketEvent.Protocol != 6)
            return;

        TcpFlowKey key = new(
            socketEvent.LocalAddress,
            socketEvent.LocalPort,
            socketEvent.RemoteAddress,
            socketEvent.RemotePort);
        string? logMessage = null;

        lock (_gate)
        {
            PruneExpiredEntries(socketEvent.CapturedAtUtc);

            if (socketEvent.EventType == "CONNECT")
            {
                _socketConnections[key] = socketEvent.CapturedAtUtc;
                _socketConnectionQpc[key] = socketEvent.NativeTimestampQpc;

                if (_pendingSyns.TryGetValue(key, out WinDivertNetworkEvent? pending))
                {
                    bool socketPrecedesSyn =
                        socketEvent.NativeTimestampQpc > 0 &&
                        pending.NativeTimestampQpc > 0 &&
                        socketEvent.NativeTimestampQpc <= pending.NativeTimestampQpc;
                    string matchType = socketPrecedesSyn
                        ? "MATCH_SOCKET_PRE_SYN"
                        : "MATCH_LATE_SOCKET";

                    logMessage =
                        $"{socketEvent.CapturedAtUtc:O} {matchType} " +
                        $"PID={_processId} {FormatKey(key)} " +
                        $"SOCKET_ENDPOINT={socketEvent.EndpointId} " +
                        $"SYN_SEQ=0x{pending.TcpSequenceNumber:X8} " +
                        $"SOCKET_QPC={socketEvent.NativeTimestampQpc} " +
                        $"NET_QPC={pending.NativeTimestampQpc}";
                }
                else
                {
                    logMessage =
                        $"{socketEvent.CapturedAtUtc:O} SOCKET_CONNECT " +
                        $"PID={_processId} {FormatKey(key)} " +
                        $"ENDPOINT={socketEvent.EndpointId} " +
                        $"QPC={socketEvent.NativeTimestampQpc}";
                }
            }
            else if (socketEvent.EventType == "CLOSE")
            {
                _socketConnections.Remove(key);
                _socketConnectionQpc.Remove(key);
                logMessage =
                    $"{socketEvent.CapturedAtUtc:O} SOCKET_CLOSE " +
                    $"PID={_processId} {FormatKey(key)} " +
                    $"ENDPOINT={socketEvent.EndpointId}";
            }
        }

        if (logMessage is not null)
            Console.WriteLine(logMessage);
    }

    private void HandleFlowEvent(WinDivertFlowEvent flowEvent)
    {
        if (flowEvent.Protocol != 6)
            return;

        TcpFlowKey key = new(
            flowEvent.LocalAddress,
            flowEvent.LocalPort,
            flowEvent.RemoteAddress,
            flowEvent.RemotePort);
        string? logMessage = null;

        lock (_gate)
        {
            PruneExpiredEntries(flowEvent.ObservedAtUtc);

            if (flowEvent.EventType == "ESTABLISHED")
            {
                _flowConnections[key] = flowEvent.ObservedAtUtc;

                if (_pendingSyns.TryGetValue(key, out WinDivertNetworkEvent? pending))
                {
                    logMessage =
                        $"{flowEvent.ObservedAtUtc:O} FLOW_CONFIRM " +
                        $"PID={flowEvent.ProcessId} {FormatKey(key)} " +
                        $"SYN={pending.CapturedAtUtc:O} " +
                        $"SYN_SEQ=0x{pending.TcpSequenceNumber:X8} " +
                        $"FLOW_ENDPOINT={flowEvent.EndpointId} " +
                        $"FLOW_QPC={flowEvent.NativeTimestampQpc}";
                }
            }
            else if (flowEvent.EventType == "DELETED")
            {
                _flowConnections.Remove(key);
                logMessage =
                    $"{flowEvent.ObservedAtUtc:O} FLOW_DELETED " +
                    $"PID={flowEvent.ProcessId} {FormatKey(key)} " +
                    $"ENDPOINT={flowEvent.EndpointId}";
            }
        }

        if (logMessage is not null)
            Console.WriteLine(logMessage);
    }

    private void HandleNetworkEvent(WinDivertNetworkEvent networkEvent)
    {
        TcpFlowKey key = new(
            networkEvent.SourceAddress,
            networkEvent.SourcePort,
            networkEvent.DestinationAddress,
            networkEvent.DestinationPort);
        string logMessage;
        string? confirmationMessage = null;
        bool socketPrecedesSyn = false;

        lock (_gate)
        {
            PruneExpiredEntries(networkEvent.CapturedAtUtc);

            bool socketMatched = _socketConnections.ContainsKey(key);
            bool flowMatched = _flowConnections.ContainsKey(key);
            socketPrecedesSyn =
                socketMatched &&
                _socketConnectionQpc.TryGetValue(key, out long socketQpc) &&
                socketQpc > 0 &&
                networkEvent.NativeTimestampQpc > 0 &&
                socketQpc <= networkEvent.NativeTimestampQpc;

            _pendingSyns[key] = networkEvent;

            string correlation = socketPrecedesSyn
                ? "MATCH_SOCKET_PRE_SYN"
                : socketMatched
                    ? "MATCH_SOCKET_ORDER_UNCERTAIN"
                    : flowMatched
                        ? "MATCH_FLOW_ONLY"
                        : "PENDING_SOCKET";

            logMessage =
                $"{networkEvent.CapturedAtUtc:O} {correlation} " +
                $"{FormatKey(key)} " +
                $"Flags=0x{networkEvent.TcpFlags:X2} " +
                $"TcpHeaderLength={networkEvent.TcpHeaderLength} " +
                $"Options={networkEvent.TcpOptionsHex} " +
                $"SYN_SEQ=0x{networkEvent.TcpSequenceNumber:X8} " +
                $"NET_QPC={networkEvent.NativeTimestampQpc}";

            if (socketMatched && flowMatched)
            {
                confirmationMessage =
                    $"{networkEvent.CapturedAtUtc:O} MATCH_CONFIRMED " +
                    $"PID={_processId} {FormatKey(key)}";
            }
        }

        Console.WriteLine(logMessage);

        if (confirmationMessage is not null)
            Console.WriteLine(confirmationMessage);

        if (_markerPreview && socketPrecedesSyn)
        {
            TcpSynMarkResult markerStatus = TcpSynMarker.TryMark(
                networkEvent.PacketBytes,
                out byte[] markedPacket);

            Console.WriteLine(
                $"{networkEvent.CapturedAtUtc:O} MARKER_PREVIEW " +
                $"PID={_processId} {FormatKey(key)} " +
                $"Marker={markerStatus} " +
                $"Length={networkEvent.PacketBytes.Length}->{markedPacket.Length} " +
                $"OptionsBefore={networkEvent.TcpOptionsHex} " +
                $"OptionsAfter={GetTcpOptionsHex(markedPacket)}");
        }
        else if (_markerPreview)
        {
            Console.WriteLine(
                $"{networkEvent.CapturedAtUtc:O} MARKER_SKIPPED " +
                $"{FormatKey(key)} Reason=SOCKET_NOT_CONFIRMED_BEFORE_SYN");
        }
    }

    private void PruneExpiredEntries(DateTimeOffset now)
    {
        DateTimeOffset cutoff = now - EntryLifetime;

        foreach (KeyValuePair<TcpFlowKey, DateTimeOffset> item in _socketConnections.ToArray())
        {
            if (item.Value < cutoff)
            {
                _socketConnections.Remove(item.Key);
                _socketConnectionQpc.Remove(item.Key);
            }
        }

        RemoveExpired(_flowConnections, cutoff);

        foreach (KeyValuePair<TcpFlowKey, WinDivertNetworkEvent> item in _pendingSyns.ToArray())
        {
            if (item.Value.CapturedAtUtc < cutoff)
                _pendingSyns.Remove(item.Key);
        }

        TrimOldestSocketConnections();
        TrimOldest(_flowConnections);

        if (_pendingSyns.Count > MaxEntries)
        {
            foreach (KeyValuePair<TcpFlowKey, WinDivertNetworkEvent> item in
                _pendingSyns.OrderBy(pair => pair.Value.CapturedAtUtc)
                    .Take(_pendingSyns.Count - MaxEntries).ToArray())
            {
                _pendingSyns.Remove(item.Key);
            }
        }
    }

    private void TrimOldestSocketConnections()
    {
        if (_socketConnections.Count <= MaxEntries)
            return;

        foreach (KeyValuePair<TcpFlowKey, DateTimeOffset> item in
            _socketConnections.OrderBy(pair => pair.Value)
                .Take(_socketConnections.Count - MaxEntries).ToArray())
        {
            _socketConnections.Remove(item.Key);
            _socketConnectionQpc.Remove(item.Key);
        }
    }

    private static void RemoveExpired(
        Dictionary<TcpFlowKey, DateTimeOffset> entries,
        DateTimeOffset cutoff)
    {
        foreach (KeyValuePair<TcpFlowKey, DateTimeOffset> item in entries.ToArray())
        {
            if (item.Value < cutoff)
                entries.Remove(item.Key);
        }
    }

    private static void TrimOldest(Dictionary<TcpFlowKey, DateTimeOffset> entries)
    {
        if (entries.Count <= MaxEntries)
            return;

        foreach (KeyValuePair<TcpFlowKey, DateTimeOffset> item in
            entries.OrderBy(pair => pair.Value)
                .Take(entries.Count - MaxEntries).ToArray())
        {
            entries.Remove(item.Key);
        }
    }

    private static string FormatKey(TcpFlowKey key)
    {
        return $"{key.LocalAddress}:{key.LocalPort} -> " +
            $"{key.RemoteAddress}:{key.RemotePort} TCP";
    }

    private static string GetTcpOptionsHex(byte[] packet)
    {
        if (packet.Length < 20 || (packet[0] >> 4) != 4)
            return "";

        int ipHeaderLength = (packet[0] & 0x0F) * 4;
        if (ipHeaderLength < 20 || packet.Length < ipHeaderLength + 20)
            return "";

        int tcpHeaderLength = (packet[ipHeaderLength + 12] >> 4) * 4;
        if (tcpHeaderLength < 20 || tcpHeaderLength > 60 ||
            packet.Length < ipHeaderLength + tcpHeaderLength)
        {
            return "";
        }

        int optionsLength = tcpHeaderLength - 20;
        return optionsLength == 0
            ? ""
            : Convert.ToHexString(
                packet.AsSpan(ipHeaderLength + 20, optionsLength));
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        _networkMonitor.Dispose();
        _flowMonitor.Dispose();
        _socketMonitor.Dispose();
    }

    private readonly record struct TcpFlowKey(
        IPAddress LocalAddress,
        int LocalPort,
        IPAddress RemoteAddress,
        int RemotePort);
}
