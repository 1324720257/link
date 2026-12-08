namespace ClashTrafficMarker.Models;

public sealed class ScanResult
{
    public DateTime ScanTime { get; set; } = DateTime.Now;
    public List<string> ConfigFiles { get; set; } = new();
    public List<ProxyNode> Nodes { get; set; } = new();
    public List<string> Errors { get; set; } = new();
    public int TotalFiles => ConfigFiles.Count;
    public int TotalNodes => Nodes.Count;
}
