using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security;
using ClashTrafficMarker.Windows;

namespace ClashTrafficMarker.Mihomo;

public sealed class WindowsProcessAssociation
{
    public string Status { get; set; } = "";
    public string MatchMethod { get; set; } = "";
    public uint? ProcessId { get; set; }
    public string ProcessName { get; set; } = "";
    public string ExecutablePath { get; set; } = "";
    public string LocalEndpoint { get; set; } = "";
    public string RemoteEndpoint { get; set; } = "";
    public string TcpState { get; set; } = "";
}

public sealed class SocketCorrelationSummary
{
    public int TcpConnections { get; set; }
    public int Matched { get; set; }
    public int PartialMatches { get; set; }
    public int NotMatched { get; set; }
    public int Ambiguous { get; set; }
    public int NonTcpSkipped { get; set; }
}

public static class MihomoSocketCorrelator
{
    public static SocketCorrelationSummary AssociateConnections(
        IEnumerable<MihomoConnection> mihomoConnections,
        IReadOnlyCollection<WindowsTcpConnection> windowsConnections)
    {
        // 只关联 ESTABLISHED，避免把 TIME_WAIT 等残留项归属给错误进程。
        WindowsTcpConnection[] sockets = windowsConnections
            .Where(socket => socket.State == 5)
            .ToArray();
        SocketCorrelationSummary summary = new();

        foreach (MihomoConnection connection in mihomoConnections)
        {
            MihomoConnectionMetadata metadata = connection.Metadata;

            if (!string.Equals(metadata.Network, "tcp", StringComparison.OrdinalIgnoreCase))
            {
                connection.WindowsAssociation = new WindowsProcessAssociation
                {
                    Status = "NotTcp"
                };
                summary.NonTcpSkipped++;
                continue;
            }

            summary.TcpConnections++;
            connection.WindowsAssociation = AssociateOne(metadata, sockets);

            switch (connection.WindowsAssociation.Status)
            {
                case "Matched":
                    summary.Matched++;
                    break;
                case "PartialMatch":
                    summary.PartialMatches++;
                    break;
                case "Ambiguous":
                    summary.Ambiguous++;
                    break;
                default:
                    summary.NotMatched++;
                    break;
            }
        }

        return summary;
    }

    private static WindowsProcessAssociation AssociateOne(
        MihomoConnectionMetadata metadata,
        IReadOnlyCollection<WindowsTcpConnection> sockets)
    {
        if (!TryParseEndpoint(
                metadata.SourceIp, metadata.SourcePort,
                out IPAddress? sourceAddress, out int sourcePort))
        {
            return new WindowsProcessAssociation { Status = "InvalidSourceEndpoint" };
        }

        WindowsTcpConnection[] localMatches = sockets
            .Where(socket =>
                AddressEquals(socket.LocalAddress, sourceAddress) &&
                socket.LocalPort == sourcePort)
            .ToArray();

        bool hasInboundAddress = !string.IsNullOrWhiteSpace(metadata.InboundIp);
        bool hasInboundPort = !string.IsNullOrWhiteSpace(metadata.InboundPort);

        if (hasInboundAddress && hasInboundPort)
        {
            if (!TryParseEndpoint(
                    metadata.InboundIp, metadata.InboundPort,
                    out IPAddress? inboundAddress, out int inboundPort))
            {
                return new WindowsProcessAssociation { Status = "InvalidInboundEndpoint" };
            }

            WindowsTcpConnection[] exactMatches = localMatches
                .Where(socket =>
                    AddressEquals(socket.RemoteAddress, inboundAddress) &&
                    socket.RemotePort == inboundPort)
                .ToArray();

            if (exactMatches.Length == 1)
                return BuildAssociation(exactMatches[0], "Matched", "FourTuple");

            if (exactMatches.Length > 1)
                return new WindowsProcessAssociation { Status = "Ambiguous" };

            // 入站端点已提供但四元组不一致时，不用源端口单独推断 PID。
            return new WindowsProcessAssociation
            {
                Status = localMatches.Length > 0 ? "EndpointMismatch" : "NotFound"
            };
        }

        if (localMatches.Length == 1)
            return BuildAssociation(localMatches[0], "PartialMatch", "LocalEndpointOnly");

        return new WindowsProcessAssociation
        {
            Status = localMatches.Length > 1 ? "Ambiguous" : "NotFound"
        };
    }

    private static WindowsProcessAssociation BuildAssociation(
        WindowsTcpConnection socket,
        string status,
        string matchMethod)
    {
        WindowsProcessAssociation association = new()
        {
            Status = status,
            MatchMethod = matchMethod,
            ProcessId = socket.ProcessId,
            LocalEndpoint = FormatEndpoint(socket.LocalAddress, socket.LocalPort),
            RemoteEndpoint = FormatEndpoint(socket.RemoteAddress, socket.RemotePort),
            TcpState = socket.StateName
        };

        if (socket.ProcessId > int.MaxValue)
            return association;

        try
        {
            using Process process = Process.GetProcessById((int)socket.ProcessId);
            association.ProcessName = process.ProcessName;

            try
            {
                association.ExecutablePath = process.MainModule?.FileName ?? "";
            }
            catch (Exception ex) when (
                ex is InvalidOperationException ||
                ex is System.ComponentModel.Win32Exception ||
                ex is NotSupportedException ||
                ex is SecurityException)
            {
                // PID/Socket 关联仍然有效；路径读取权限不足时保留为空。
            }
        }
        catch (ArgumentException)
        {
            // 进程可能在 TCP 表采集后、读取进程信息前退出。
        }
        catch (InvalidOperationException)
        {
            // 进程可能已退出。
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // 当前用户可能无权查询该进程。
        }
        catch (SecurityException)
        {
            // 当前用户可能无权查询该进程。
        }

        return association;
    }

    private static bool TryParseEndpoint(
        string addressText,
        string portText,
        out IPAddress? address,
        out int port)
    {
        address = null;
        port = 0;

        return IPAddress.TryParse(addressText, out address) &&
            int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out port) &&
            port is >= 1 and <= 65535;
    }

    private static bool AddressEquals(IPAddress left, IPAddress? right)
    {
        if (right == null)
            return false;

        if (left.IsIPv4MappedToIPv6)
            left = left.MapToIPv4();

        if (right.IsIPv4MappedToIPv6)
            right = right.MapToIPv4();

        return left.Equals(right);
    }

    private static string FormatEndpoint(IPAddress address, int port)
    {
        string addressText = address.AddressFamily == AddressFamily.InterNetworkV6
            ? $"[{address}]"
            : address.ToString();

        return $"{addressText}:{port}";
    }
}
