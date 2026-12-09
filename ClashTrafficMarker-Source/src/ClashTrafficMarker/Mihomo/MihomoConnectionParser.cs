namespace ClashTrafficMarker.Mihomo;

public static class MihomoConnectionParser
{
    public static IReadOnlyList<MihomoConnection> GetConnections(
        IEnumerable<MihomoConnection> connections)
    {
        // 此处保留 TCP 和 UDP。报文修改阶段必须另行按 IP 协议判断，
        // 不允许因为连接采集阶段的筛选而丢失 UDP 连接信息。
        return connections.ToArray();
    }

    public static IReadOnlyList<MihomoConnection> GetTcpConnections(
        IEnumerable<MihomoConnection> connections)
    {
        return connections
            .Where(connection => string.Equals(
                connection.Metadata.Network, "tcp",
                StringComparison.OrdinalIgnoreCase))
            .ToArray();
    }
}
