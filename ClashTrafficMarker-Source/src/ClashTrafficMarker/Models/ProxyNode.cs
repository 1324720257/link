namespace ClashTrafficMarker.Models;

public sealed class ProxyNode
{
    public string Name { get; set; } = "";
    public string Type { get; set; } = "";
    public byte ProtocolId { get; set; } = 255;
    public string Server { get; set; } = "";
    public int Port { get; set; }
    public string ConfigPath { get; set; } = "";
    public string NodeId { get; set; } = "";

    // 第一阶段只代表节点定义存在于配置中，不代表节点当前正在使用。
    public bool Enabled { get; set; } = true;
}
