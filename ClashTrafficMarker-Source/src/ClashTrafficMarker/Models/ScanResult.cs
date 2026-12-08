namespace ClashTrafficMarker.Models;

public sealed class ScanResult
{
    public DateTime ScanTime { get; set; } = DateTime.Now;

    // 扫描到的全部 YAML/YML 文件。
    public List<string> ScannedFiles { get; set; } = new();

    // 至少包含根级 proxies: 节点的 YAML 文件。
    public List<string> ConfigFiles { get; set; } = new();

    public List<ProxyNode> Nodes { get; set; } = new();
    public List<string> Errors { get; set; } = new();

    public int TotalFiles => ScannedFiles.Count;
    public int TotalConfigFiles => ConfigFiles.Count;
    public int TotalNodes => Nodes.Count;
}
