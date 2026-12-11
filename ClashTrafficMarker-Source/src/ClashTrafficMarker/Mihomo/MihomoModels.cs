using System.Text.Json;
using System.Text.Json.Serialization;

namespace ClashTrafficMarker.Mihomo;

public sealed class MihomoVersionResponse
{
    [JsonPropertyName("meta")]
    public bool Meta { get; set; }

    [JsonPropertyName("version")]
    public string Version { get; set; } = "";
}

public sealed class MihomoProxiesResponse
{
    [JsonPropertyName("proxies")]
    public Dictionary<string, JsonElement> Proxies { get; set; } = new();
}

public sealed class MihomoConnectionsResponse
{
    [JsonPropertyName("connections")]
    public List<MihomoConnection> Connections { get; set; } = new();

    [JsonPropertyName("uploadTotal")]
    public long UploadTotal { get; set; }

    [JsonPropertyName("downloadTotal")]
    public long DownloadTotal { get; set; }
}

public sealed class MihomoConnection
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = "";

    [JsonPropertyName("metadata")]
    public MihomoConnectionMetadata Metadata { get; set; } = new();

    [JsonPropertyName("upload")]
    public long Upload { get; set; }

    [JsonPropertyName("download")]
    public long Download { get; set; }

    [JsonPropertyName("start")]
    public string Start { get; set; } = "";

    [JsonPropertyName("chains")]
    public List<string> Chains { get; set; } = new();

    [JsonPropertyName("rule")]
    public string Rule { get; set; } = "";

    [JsonPropertyName("rulePayload")]
    public string RulePayload { get; set; } = "";

    [JsonExtensionData]
    public Dictionary<string, JsonElement>? AdditionalFields { get; set; }

    public WindowsProcessAssociation? WindowsAssociation { get; set; }
}

public sealed class MihomoConnectionMetadata
{
    [JsonPropertyName("network")]
    public string Network { get; set; } = "";

    [JsonPropertyName("type")]
    public string Type { get; set; } = "";

    [JsonPropertyName("sourceIP")]
    public string SourceIp { get; set; } = "";

    [JsonPropertyName("sourcePort")]
    public string SourcePort { get; set; } = "";

    [JsonPropertyName("destinationIP")]
    public string DestinationIp { get; set; } = "";

    [JsonPropertyName("destinationPort")]
    public string DestinationPort { get; set; } = "";

    [JsonPropertyName("inboundIP")]
    public string InboundIp { get; set; } = "";

    [JsonPropertyName("inboundPort")]
    public string InboundPort { get; set; } = "";

    [JsonPropertyName("inboundName")]
    public string InboundName { get; set; } = "";

    [JsonPropertyName("inboundUser")]
    public string InboundUser { get; set; } = "";

    [JsonPropertyName("host")]
    public string Host { get; set; } = "";

    [JsonPropertyName("dnsMode")]
    public string DnsMode { get; set; } = "";

    [JsonPropertyName("uid")]
    public int Uid { get; set; }

    [JsonPropertyName("process")]
    public string Process { get; set; } = "";

    [JsonPropertyName("processPath")]
    public string ProcessPath { get; set; } = "";

    [JsonPropertyName("remoteDestination")]
    public string RemoteDestination { get; set; } = "";

    [JsonPropertyName("sniffHost")]
    public string SniffHost { get; set; } = "";

    [JsonPropertyName("specialProxy")]
    public string SpecialProxy { get; set; } = "";

    [JsonPropertyName("specialRules")]
    public string SpecialRules { get; set; } = "";

    [JsonExtensionData]
    public Dictionary<string, JsonElement>? AdditionalFields { get; set; }
}

public sealed class MihomoRuntimeState
{
    public DateTimeOffset CollectedAt { get; set; } = DateTimeOffset.Now;
    public string Controller { get; set; } = "";
    public string MihomoVersion { get; set; } = "";
    public int ProxyCount { get; set; }
    public int ConnectionCount { get; set; }
    public long UploadTotal { get; set; }
    public long DownloadTotal { get; set; }
    public Dictionary<string, JsonElement> Proxies { get; set; } = new();
    public List<MihomoConnection> Connections { get; set; } = new();
    public OuterSocketSnapshot OuterSocketSnapshot { get; set; } = new();
}
