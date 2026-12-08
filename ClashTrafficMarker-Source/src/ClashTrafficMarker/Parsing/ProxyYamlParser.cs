using System.Security.Cryptography;
using System.Text;
using YamlDotNet.RepresentationModel;
using ClashTrafficMarker.Models;

namespace ClashTrafficMarker.Parsing;

public sealed class ProxyYamlParser
{
    /// <summary>
    /// 快速判断文件是否包含根级 proxies: 节点。
    /// 非代理 YAML（例如 ruleset 文件）不会进入完整 YAML 解析流程。
    /// </summary>
    public bool HasTopLevelProxies(string filePath)
    {
        using StreamReader reader = File.OpenText(filePath);
        string? line;

        while ((line = reader.ReadLine()) != null)
        {
            if (line.Length == 0)
                continue;

            // UTF-8 BOM 可能出现在文件第一行。
            if (line[0] == '\uFEFF')
                line = line.Substring(1);

            // 根级 YAML 键不能有缩进；忽略注释、空行及嵌套字段。
            if (line.Length == 0 ||
                char.IsWhiteSpace(line[0]) ||
                line[0] == '#')
            {
                continue;
            }

            int colonIndex = line.IndexOf(':');
            if (colonIndex < 0)
                continue;

            string key = line.Substring(0, colonIndex).Trim();
            key = key.Trim('"', '\'');

            if (string.Equals(key, "proxies", StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    public IReadOnlyList<ProxyNode> ParseFile(string filePath)
    {
        List<ProxyNode> result = new();

        using StreamReader reader = File.OpenText(filePath);
        YamlStream yaml = new();
        yaml.Load(reader);

        foreach (YamlDocument document in yaml.Documents)
        {
            if (document.RootNode is not YamlMappingNode root)
                continue;

            if (!TryGetValue(root, "proxies", out YamlNode? proxiesNode) ||
                proxiesNode is not YamlSequenceNode proxies)
            {
                continue;
            }

            foreach (YamlNode item in proxies.Children)
            {
                if (item is not YamlMappingNode proxy)
                    continue;

                string name = GetScalar(proxy, "name");
                string type = GetScalar(proxy, "type").Trim().ToLowerInvariant();
                string server = GetScalar(proxy, "server");
                string portText = GetScalar(proxy, "port");

                if (string.IsNullOrWhiteSpace(type) ||
                    string.IsNullOrWhiteSpace(server) ||
                    !int.TryParse(portText, out int port) ||
                    port is < 1 or > 65535)
                {
                    continue;
                }

                ProxyNode node = new()
                {
                    Name = string.IsNullOrWhiteSpace(name)
                        ? $"{type}@{server}:{port}"
                        : name,
                    Type = type,
                    ProtocolId = ProtocolMapper.GetId(type),
                    Server = server,
                    Port = port,
                    ConfigPath = Path.GetFullPath(filePath),
                    Enabled = true
                };

                node.NodeId = CreateNodeId(node);
                result.Add(node);
            }
        }

        return result;
    }

    private static bool TryGetValue(
        YamlMappingNode mapping, string key, out YamlNode? value)
    {
        foreach (KeyValuePair<YamlNode, YamlNode> pair in mapping.Children)
        {
            if (pair.Key is YamlScalarNode scalar &&
                string.Equals(scalar.Value, key, StringComparison.OrdinalIgnoreCase))
            {
                value = pair.Value;
                return true;
            }
        }

        value = null;
        return false;
    }

    private static string GetScalar(YamlMappingNode mapping, string key)
    {
        if (!TryGetValue(mapping, key, out YamlNode? node))
            return "";

        return node is YamlScalarNode scalar ? scalar.Value ?? "" : "";
    }

    private static string CreateNodeId(ProxyNode node)
    {
        string identity = string.Join("|",
            node.Type.ToLowerInvariant(),
            node.Server.Trim().ToLowerInvariant(),
            node.Port.ToString(),
            node.Name.Trim());

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(identity));
        return Convert.ToHexString(hash.AsSpan(0, 12)).ToLowerInvariant();
    }
}
