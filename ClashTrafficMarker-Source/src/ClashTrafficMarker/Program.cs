using ClashTrafficMarker.Discovery;
using ClashTrafficMarker.Mihomo;
using ClashTrafficMarker.Models;
using ClashTrafficMarker.Output;
using ClashTrafficMarker.Parsing;
using ClashTrafficMarker.Windows;

namespace ClashTrafficMarker;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        try
        {
            if (HasFlag(args, "--runtime"))
                return await RunRuntimeModeAsync(args);

            return RunConfigScanMode(args);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ERROR] {ex.Message}");
            return 1;
        }
    }

    private static int RunConfigScanMode(string[] args)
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
        Console.WriteLine($"发现配置文件: {result.TotalFiles}");
        Console.WriteLine($"识别代理节点: {result.TotalNodes}");
        Console.WriteLine($"错误数量: {result.Errors.Count}");
        Console.WriteLine($"结果文件: {Path.GetFullPath(outputPath)}");

        foreach (string error in result.Errors)
            Console.Error.WriteLine($"[WARN] {error}");

        return result.TotalNodes > 0 ? 0 : 2;
    }

    private static async Task<int> RunRuntimeModeAsync(string[] args)
    {
        string? controller = GetOption(args, "--controller");
        if (string.IsNullOrWhiteSpace(controller))
        {
            Console.Write("请输入 Mihomo External Controller 完整地址: ");
            controller = Console.ReadLine()?.Trim();
        }

        if (string.IsNullOrWhiteSpace(controller))
            throw new ArgumentException("未提供 Mihomo Controller 地址。");

        string outputPath = GetOption(args, "--runtime-output") ??
            Path.Combine(AppContext.BaseDirectory, "output", "runtime-state.json");

        Console.Write("请输入 Mihomo API Secret（无 Secret 可直接回车）: ");
        string secret = ReadSecret();

        using MihomoApiClient client = new(controller, secret);
        MihomoRuntimeState state = await client.CollectRuntimeStateAsync();

        // 连接采集阶段不筛掉 UDP；TCP/UDP 都写入运行时数据。
        state.Connections = MihomoConnectionParser
            .GetConnections(state.Connections).ToList();

        IReadOnlyList<WindowsTcpConnection> windowsSockets =
            WindowsTcpConnectionTable.GetConnections();

        SocketCorrelationSummary correlation =
            MihomoSocketCorrelator.AssociateConnections(
                state.Connections, windowsSockets);

        RuntimeJsonExporter.Write(state, outputPath);

        int tcpCount = MihomoConnectionParser.GetTcpConnections(
            state.Connections).Count;
        int udpCount = state.Connections.Count - tcpCount;

        Console.WriteLine($"Mihomo 版本: {state.MihomoVersion}");
        Console.WriteLine($"代理/策略组数量: {state.ProxyCount}");
        Console.WriteLine($"活动连接总数: {state.ConnectionCount}");
        Console.WriteLine($"TCP 连接数: {tcpCount}");
        Console.WriteLine($"UDP 连接数: {udpCount}");
        Console.WriteLine($"Windows TCP Socket 数量: {windowsSockets.Count}");
        Console.WriteLine("Windows TCP Socket 状态分布:");
        foreach (KeyValuePair<string, int> stateCount in correlation.TcpStateCounts)
            Console.WriteLine($"  {stateCount.Key}: {stateCount.Value}");
        Console.WriteLine($"四元组匹配成功: {correlation.Matched}");
        Console.WriteLine($"仅源端点匹配（待核实）: {correlation.PartialMatches}");
        Console.WriteLine($"未匹配: {correlation.NotMatched}");
        Console.WriteLine($"存在歧义: {correlation.Ambiguous}");
        Console.WriteLine($"非 TCP 跳过: {correlation.NonTcpSkipped}");
        Console.WriteLine($"累计上传: {state.UploadTotal}");
        Console.WriteLine($"累计下载: {state.DownloadTotal}");
        Console.WriteLine($"运行时数据: {Path.GetFullPath(outputPath)}");

        return 0;
    }

    private static string ReadSecret()
    {
        string secret = "";
        ConsoleKeyInfo key;

        while (true)
        {
            key = Console.ReadKey(intercept: true);

            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                break;
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (secret.Length > 0)
                    secret = secret[..^1];

                continue;
            }

            if (!char.IsControl(key.KeyChar))
                secret += key.KeyChar;
        }

        return secret;
    }

    private static bool HasFlag(string[] args, string name)
    {
        return args.Any(arg => string.Equals(
            arg, name, StringComparison.OrdinalIgnoreCase));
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
