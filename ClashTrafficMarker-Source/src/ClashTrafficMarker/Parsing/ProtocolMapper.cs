namespace ClashTrafficMarker.Parsing;

public static class ProtocolMapper
{
    // 编号一经发布应保持稳定，后续驱动和 Suricata 规则共用此表。
    private static readonly Dictionary<string, byte> ProtocolIds =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["ss"] = 1,
            ["shadowsocks"] = 1,
            ["vmess"] = 2,
            ["vless"] = 3,
            ["trojan"] = 4,
            ["socks5"] = 5,
            ["socks"] = 5,
            ["http"] = 6,
            ["https"] = 6,
            ["hysteria2"] = 7,
            ["hy2"] = 7,
            ["tuic"] = 8,
            ["snell"] = 9,
            ["ssh"] = 10,
            ["wireguard"] = 11,
            ["anytls"] = 12
        };

    public static byte GetId(string? type)
    {
        if (string.IsNullOrWhiteSpace(type))
            return 255;

        return ProtocolIds.TryGetValue(type.Trim(), out byte id) ? id : (byte)255;
    }
}
