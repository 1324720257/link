using System.Net;
using ClashTrafficMarker.Models;
using ClashTrafficMarker.Windows;

namespace ClashTrafficMarker.Mihomo;

public sealed class OuterProxySocket
{
    public uint ProcessId { get; set; }
    public string LocalAddress { get; set; } = "";
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = "";
    public int RemotePort { get; set; }
    public string TcpState { get; set; } = "";
    public bool IsActive { get; set; }
    public bool IsPending { get; set; }
    // Count of Runtime connections sharing this remote endpoint; not an exact socket-to-connection mapping.
    public int CandidateRuntimeConnectionCount { get; set; }
    public List<string> NodeNames { get; set; } = new();
    public List<string> NodeIds { get; set; } = new();
    public List<string> Servers { get; set; } = new();
    public List<string> Protocols { get; set; } = new();
}

public sealed class OuterSocketSnapshot
{
    public DateTimeOffset CollectedAt { get; set; } = DateTimeOffset.Now;
    public uint MihomoProcessId { get; set; }
    public int RuntimeTcpConnectionCount { get; set; }
    public int MatchedRuntimeConnectionCount { get; set; }
    public int UnmatchedRuntimeConnectionCount { get; set; }
    public int UnresolvedNodeConnectionCount { get; set; }
    public int DirectConnectionCount { get; set; }
    public int AmbiguousNodeCount { get; set; }
    public int MatchedSocketCount { get; set; }
    public int ActiveSocketCount { get; set; }
    public int PendingSocketCount { get; set; }
    public int ClosingSocketCount { get; set; }
    public List<OuterProxySocket> Sockets { get; set; } = new();
}

public static class OuterSocketCorrelator
{
    public static OuterSocketSnapshot AssociateConnections(
        IEnumerable<MihomoConnection> mihomoConnections,
        IReadOnlyCollection<ProxyNode> proxyNodes,
        IReadOnlyCollection<WindowsTcpConnection> windowsConnections,
        uint mihomoProcessId)
    {
        Dictionary<string, List<ProxyNode>> nodesByName = proxyNodes
            .Where(node => !string.IsNullOrWhiteSpace(node.Name))
            .GroupBy(node => node.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                group => group.Key,
                group => group.ToList(),
                StringComparer.OrdinalIgnoreCase);

        Dictionary<string, OuterProxySocket> matchedSockets =
            new(StringComparer.OrdinalIgnoreCase);

        OuterSocketSnapshot snapshot = new()
        {
            CollectedAt = DateTimeOffset.Now,
            MihomoProcessId = mihomoProcessId
        };

        WindowsTcpConnection[] mihomoSockets = windowsConnections
            .Where(socket =>
                socket.ProcessId == mihomoProcessId &&
                (socket.State == 3 || socket.State == 5 || socket.State == 8))
            .ToArray();

        foreach (MihomoConnection connection in mihomoConnections)
        {
            if (!string.Equals(
                    connection.Metadata.Network, "tcp",
                    StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            snapshot.RuntimeTcpConnectionCount++;

            List<ProxyNode> chainNodes = connection.Chains
                .Where(nodesByName.ContainsKey)
                .SelectMany(name => nodesByName[name])
                .GroupBy(node => new
                {
                    Server = node.Server.Trim().ToLowerInvariant(),
                    node.Port,
                    Type = node.Type.Trim().ToLowerInvariant()
                })
                .Select(group => group.First())
                .ToList();

            if (chainNodes.Count == 0)
            {
                if (connection.Chains.Any(chain => string.Equals(
                        chain, "DIRECT", StringComparison.OrdinalIgnoreCase)))
                {
                    snapshot.DirectConnectionCount++;
                }
                else
                {
                    snapshot.UnresolvedNodeConnectionCount++;
                }

                continue;
            }

            if (chainNodes.Count > 1)
            {
                snapshot.AmbiguousNodeCount++;
                continue;
            }

            ProxyNode proxyNode = chainNodes[0];

            if (!IPAddress.TryParse(
                    connection.Metadata.RemoteDestination,
                    out IPAddress? remoteAddress))
            {
                snapshot.UnresolvedNodeConnectionCount++;
                continue;
            }

            if (proxyNode.Port is < 1 or > 65535)
            {
                snapshot.UnresolvedNodeConnectionCount++;
                continue;
            }

            WindowsTcpConnection[] endpointMatches = mihomoSockets
                .Where(socket =>
                    AddressEquals(socket.RemoteAddress, remoteAddress) &&
                    socket.RemotePort == proxyNode.Port)
                .ToArray();

            if (endpointMatches.Length == 0)
            {
                snapshot.UnmatchedRuntimeConnectionCount++;
                continue;
            }

            snapshot.MatchedRuntimeConnectionCount++;

            foreach (WindowsTcpConnection socket in endpointMatches)
            {
                string key = CreateSocketKey(socket);

                if (!matchedSockets.TryGetValue(key, out OuterProxySocket? result))
                {
                    result = new OuterProxySocket
                    {
                        ProcessId = socket.ProcessId,
                        LocalAddress = socket.LocalAddress.ToString(),
                        LocalPort = socket.LocalPort,
                        RemoteAddress = socket.RemoteAddress.ToString(),
                        RemotePort = socket.RemotePort,
                        TcpState = socket.StateName,
                        IsActive = socket.State == 5,
                        IsPending = socket.State == 3
                    };

                    matchedSockets.Add(key, result);
                }

                result.CandidateRuntimeConnectionCount++;
                AddDistinct(result.NodeNames, proxyNode.Name);
                AddDistinct(result.NodeIds, proxyNode.NodeId);
                AddDistinct(result.Servers, proxyNode.Server);
                AddDistinct(result.Protocols, proxyNode.Type);
            }
        }

        snapshot.Sockets = matchedSockets.Values
            .OrderBy(socket => socket.RemoteAddress, StringComparer.Ordinal)
            .ThenBy(socket => socket.RemotePort)
            .ThenBy(socket => socket.LocalPort)
            .ToList();

        snapshot.MatchedSocketCount = snapshot.Sockets.Count;
        snapshot.ActiveSocketCount = snapshot.Sockets.Count(socket => socket.IsActive);
        snapshot.PendingSocketCount = snapshot.Sockets.Count(socket => socket.IsPending);
        snapshot.ClosingSocketCount = snapshot.Sockets.Count(socket =>
            string.Equals(socket.TcpState, "CLOSE_WAIT", StringComparison.Ordinal));

        return snapshot;
    }

    private static bool AddressEquals(IPAddress left, IPAddress right)
    {
        if (left.IsIPv4MappedToIPv6)
            left = left.MapToIPv4();

        if (right.IsIPv4MappedToIPv6)
            right = right.MapToIPv4();

        return left.Equals(right);
    }

    private static string CreateSocketKey(WindowsTcpConnection socket)
    {
        return string.Join("|",
            socket.ProcessId,
            socket.LocalAddress,
            socket.LocalPort,
            socket.RemoteAddress,
            socket.RemotePort);
    }

    private static void AddDistinct(List<string> values, string value)
    {
        if (!string.IsNullOrWhiteSpace(value) &&
            !values.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            values.Add(value);
        }
    }
}
