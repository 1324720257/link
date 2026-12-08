using ClashTrafficMarker.Discovery;
using ClashTrafficMarker.Models;
using ClashTrafficMarker.Output;
using ClashTrafficMarker.Parsing;

namespace ClashTrafficMarker;

internal static class Program
{
    private static int Main(string[] args)
    {
        try
        {
            string? explicitRoot = GetOption(args, "--root");
            string outputPath = GetOption(args, "--output") ??
                Path.Combine(AppContext.BaseDirectory, "output", "proxy-nodes.json");

            ConfigPathDiscovery discovery = new();
            IReadOnlyList<string> roots = explicitRoot is null
                ? discovery.GetCandidateRoots()
                : new[] { Path.GetFullPath(explicitRoot) };

            ConfigFileScanner scanner = new(new ProxyYamlParser());
            ScanResult result = scanner.Scan(roots);

            JsonExporter.Write(result, outputPath);

            Console.WriteLine($"扫描目录数: {roots.Count}");
            Console.WriteLine($"扫描到 YAML 文件: {result.TotalFiles}");
            Console.WriteLine($"包含代理定义的配置文件: {result.TotalConfigFiles}");
            Console.WriteLine($"识别代理节点: {result.TotalNodes}");
            Console.WriteLine($"错误数量: {result.Errors.Count}");
            Console.WriteLine($"结果文件: {Path.GetFullPath(outputPath)}");

            foreach (string error in result.Errors)
            {
                Console.Error.WriteLine($"[WARN] {error}");
            }

            return result.TotalNodes > 0 ? 0 : 2;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ERROR] {ex.Message}");
            return 1;
        }
    }

    private static string? GetOption(string[] args, string name)
    {
        for (int i = 0; i < args.Length; i++)
        {
            if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length)
                    throw new ArgumentException($"参数 {name} 缺少值。");

                return args[i + 1];
            }
        }

        return null;
    }
}
