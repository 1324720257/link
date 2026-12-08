using ClashTrafficMarker.Models;
using ClashTrafficMarker.Parsing;

namespace ClashTrafficMarker.Discovery;

public sealed class ConfigFileScanner
{
    private const long MaxConfigFileBytes = 10 * 1024 * 1024;
    private const int MaxRecursionDepth = 6;

    private static readonly HashSet<string> ExcludedDirectories =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "rules",
            "ruleset",
            "logs",
            "cache",
            "downloads",
            "resources",
            "geo",
            "geodata"
        };

    private readonly ProxyYamlParser _parser;

    public ConfigFileScanner(ProxyYamlParser parser)
    {
        _parser = parser;
    }

    public ScanResult Scan(IEnumerable<string> roots)
    {
        ScanResult result = new();
        HashSet<string> yamlFiles = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> configFiles = new(StringComparer.OrdinalIgnoreCase);

        foreach (string root in roots)
        {
            if (!Directory.Exists(root))
            {
                result.Errors.Add($"目录不存在: {root}");
                continue;
            }

            EnumerateYamlFiles(root, yamlFiles, result.Errors);
        }

        // 记录实际扫描到的全部 YAML/YML 文件，不能只统计代理配置文件。
        result.ScannedFiles = yamlFiles
            .OrderBy(x => x, StringComparer.OrdinalIgnoreCase)
            .ToList();

        // NodeId 包含配置文件路径，因此相同节点定义出现在不同配置文件时不会互相覆盖。
        Dictionary<string, ProxyNode> uniqueNodes =
            new(StringComparer.OrdinalIgnoreCase);

        foreach (string file in result.ScannedFiles)
        {
            try
            {
                FileInfo info = new(file);
                if (info.Length > MaxConfigFileBytes)
                {
                    result.Errors.Add($"跳过超过 10MB 的文件: {file}");
                    continue;
                }

                // 仅解析根级包含 proxies: 的 YAML 文件。
                if (!_parser.HasTopLevelProxies(file))
                    continue;

                configFiles.Add(file);

                foreach (ProxyNode node in _parser.ParseFile(file))
                {
                    if (!uniqueNodes.ContainsKey(node.NodeId))
                        uniqueNodes.Add(node.NodeId, node);
                }
            }
            catch (Exception ex)
            {
                result.Errors.Add($"解析失败: {file} ({ex.Message})");
            }
        }

        result.ConfigFiles = configFiles
            .OrderBy(x => x, StringComparer.OrdinalIgnoreCase)
            .ToList();

        result.Nodes = uniqueNodes.Values
            .OrderBy(x => x.ProtocolId)
            .ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(x => x.ConfigPath, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return result;
    }

    private static void EnumerateYamlFiles(
        string root, HashSet<string> files, List<string> errors)
    {
        string fullRoot = Path.GetFullPath(root);

        // 根目录本身也可能就是 rules/ruleset 等排除目录。
        if (IsExcludedDirectory(fullRoot))
            return;

        Stack<(string Directory, int Depth)> pending = new();
        pending.Push((fullRoot, 0));

        while (pending.Count > 0)
        {
            (string currentDirectory, int depth) = pending.Pop();

            if (IsExcludedDirectory(currentDirectory))
                continue;

            try
            {
                foreach (string file in Directory.EnumerateFiles(
                             currentDirectory, "*", SearchOption.TopDirectoryOnly))
                {
                    string extension = Path.GetExtension(file);
                    if (extension.Equals(".yaml", StringComparison.OrdinalIgnoreCase) ||
                        extension.Equals(".yml", StringComparison.OrdinalIgnoreCase))
                    {
                        files.Add(Path.GetFullPath(file));
                    }
                }
            }
            catch (Exception ex)
            {
                errors.Add($"扫描目录文件失败: {currentDirectory} ({ex.Message})");
            }

            if (depth >= MaxRecursionDepth)
                continue;

            try
            {
                foreach (string directory in Directory.EnumerateDirectories(
                             currentDirectory, "*", SearchOption.TopDirectoryOnly))
                {
                    if (IsExcludedDirectory(directory))
                        continue;

                    try
                    {
                        FileAttributes attributes = File.GetAttributes(directory);
                        if ((attributes & (FileAttributes.ReparsePoint |
                                           FileAttributes.System)) != 0)
                        {
                            continue;
                        }
                    }
                    catch (Exception ex)
                    {
                        errors.Add($"读取目录属性失败: {directory} ({ex.Message})");
                        continue;
                    }

                    pending.Push((directory, depth + 1));
                }
            }
            catch (Exception ex)
            {
                errors.Add($"扫描子目录失败: {currentDirectory} ({ex.Message})");
            }
        }
    }

    private static bool IsExcludedDirectory(string path)
    {
        string directoryName = Path.GetFileName(
            path.TrimEnd(Path.DirectorySeparatorChar,
                Path.AltDirectorySeparatorChar));

        return ExcludedDirectories.Contains(directoryName);
    }
}
