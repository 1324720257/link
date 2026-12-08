namespace ClashTrafficMarker.Models;

public sealed class ProxyNode
{
    public string Name { get; set; } = "";
    public string Type { get; set; } = "";
    public byte ProtocolId { get; set; } = 255;
    public string Server { get; set; } = "";
    public int Port { get; set; }
    public string ConfigPath { get; set; } = "";

    // 节点定义 ID：同一节点出现在不同配置文件时，ID 不同。
    public string NodeId { get; set; } = "";

    // 连接匹配 ID：不包含配置路径和节点名称，用于将运行时连接映射回节点候选项。
    public string MatchId { get; set; } = "";

    // 仅表示该节点定义存在于扫描到的配置文件中，不代表当前启用或正在使用。
    public bool Configured { get; set; } = true;
}
