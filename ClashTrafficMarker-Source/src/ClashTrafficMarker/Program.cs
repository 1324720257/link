using System.Net;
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
            if (HasFlag(args, "--flow-monitor"))
                return await RunFlowMonitorModeAsync(args);

            if (HasFlag(args, "--marker-preview"))
                return await RunCorrelationMonitorModeAsync(args, markerPreview: true);

            if (HasFlag(args, "--network-monitor"))
                return await RunNetworkMonitorModeAsync(args);

            if (HasFlag(args, "--correlation-monitor"))
                return await RunCorrelationMonitorModeAsync(args);

            if (HasFlag(args, "--socket-monitor"))
                return await RunSocketMonitorModeAsync(args);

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

        uint mihomoProcessId = ResolveMihomoProcessId(
            controller, windowsSockets, GetOption(args, "--mihomo-pid"));

        SocketCorrelationSummary correlation =
            MihomoSocketCorrelator.AssociateConnections(
                state.Connections, windowsSockets);

        ConfigPathDiscovery discovery = new();
        ConfigFileScanner scanner = new(new ProxyYamlParser());
        ScanResult nodeScan = scanner.Scan(discovery.GetCandidateRoots());

        state.OuterSocketSnapshot = OuterSocketCorrelator.AssociateConnections(
            state.Connections,
            nodeScan.Nodes,
            windowsSockets,
            mihomoProcessId);

        RuntimeJsonExporter.Write(state, outputPath);

        int tcpCount = MihomoConnectionParser.GetTcpConnections(
            state.Connections).Count;
        int udpCount = state.Connections.Count - tcpCount;
        OuterSocketSnapshot outer = state.OuterSocketSnapshot;

        Console.WriteLine($"Mihomo 版本: {state.MihomoVersion}");
        Console.WriteLine($"Mihomo PID: {mihomoProcessId}");
        Console.WriteLine($"代理/策略组数量: {state.ProxyCount}");
        Console.WriteLine($"静态代理节点数量: {nodeScan.TotalNodes}");
        Console.WriteLine($"静态配置文件数量: {nodeScan.TotalFiles}");
        Console.WriteLine($"活动连接总数: {state.ConnectionCount}");
        Console.WriteLine($"TCP 连接数: {tcpCount}");
        Console.WriteLine($"UDP 连接数: {udpCount}");
        Console.WriteLine($"Windows TCP Socket 数量: {windowsSockets.Count}");
        Console.WriteLine("Windows TCP Socket 状态分布:");
        foreach (KeyValuePair<string, int> stateCount in correlation.TcpStateCounts)
            Console.WriteLine($"  {stateCount.Key}: {stateCount.Value}");
        Console.WriteLine($"内层四元组匹配成功: {correlation.Matched}");
        Console.WriteLine($"内层仅源端点匹配（待核实）: {correlation.PartialMatches}");
        Console.WriteLine($"内层未匹配: {correlation.NotMatched}");
        Console.WriteLine($"内层存在歧义: {correlation.Ambiguous}");
        Console.WriteLine($"非 TCP 跳过: {correlation.NonTcpSkipped}");
        Console.WriteLine($"外层 Runtime TCP 连接: {outer.RuntimeTcpConnectionCount}");
        Console.WriteLine($"外层匹配 Runtime 连接: {outer.MatchedRuntimeConnectionCount}");
        Console.WriteLine($"外层未匹配 Runtime 连接: {outer.UnmatchedRuntimeConnectionCount}");
        Console.WriteLine($"外层 DIRECT 连接: {outer.DirectConnectionCount}");
        Console.WriteLine($"外层节点无法解析: {outer.UnresolvedNodeConnectionCount}");
        Console.WriteLine($"外层节点定义歧义: {outer.AmbiguousNodeCount}");
        Console.WriteLine($"外层唯一 Socket: {outer.MatchedSocketCount}");
        Console.WriteLine($"  ESTABLISHED: {outer.ActiveSocketCount}");
        Console.WriteLine($"  SYN_SENT: {outer.PendingSocketCount}");
        Console.WriteLine($"  CLOSE_WAIT: {outer.ClosingSocketCount}");
        Console.WriteLine($"累计上传: {state.UploadTotal}");
        Console.WriteLine($"累计下载: {state.DownloadTotal}");
        Console.WriteLine($"运行时数据: {Path.GetFullPath(outputPath)}");

        foreach (string error in nodeScan.Errors)
            Console.Error.WriteLine($"[WARN] 配置扫描: {error}");

        return 0;
    }


    private static async Task<int> RunCorrelationMonitorModeAsync(
        string[] args, bool markerPreview = false)
    {
        uint processId;
        string? processIdText = GetOption(args, "--mihomo-pid");

        if (!string.IsNullOrWhiteSpace(processIdText))
        {
            if (!uint.TryParse(processIdText, out processId) || processId == 0)
                throw new ArgumentException("--mihomo-pid 必须是有效的正整数 PID。");
        }
        else if (markerPreview)
        {
            IReadOnlyList<WindowsTcpConnection> sockets =
                WindowsTcpConnectionTable.GetConnections();
            processId = ResolveMihomoProcessId(
                GetOption(args, "--controller") ?? "http://127.0.0.1:9097",
                sockets,
                null);
        }
        else
        {
            throw new ArgumentException("--correlation-monitor 必须同时指定有效的 --mihomo-pid。");
        }

        using CancellationTokenSource cts = new();

        ConsoleCancelEventHandler cancelHandler = (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            cts.Cancel();
        };

        Console.CancelKeyPress += cancelHandler;

        try
        {
            using MihomoTcpCorrelationMonitor monitor =
                new(processId, markerPreview);

            Console.WriteLine(
                markerPreview
                    ? $"启动 Mihomo 动态 SOCKET 关联 + SYN 标记预览，PID={processId}。"
                    : $"启动 Mihomo TCP SOCKET/FLOW + NETWORK SYN 关联监控，PID={processId}。");
            Console.WriteLine("NETWORK 捕获所有出站 IPv4 TCP 初始 SYN，不限制目的 IP 或端口。");
            Console.WriteLine("仅修改内存中的报文副本；不阻断、不注入、不修改真实网络报文。");
            Console.WriteLine("只有 SOCKET CONNECT 的 QPC 时间确认早于 SYN 时才执行标记预览。");
            Console.WriteLine("MATCH_LATE_SOCKET / ORDER_UNCERTAIN 不会执行标记。");
            Console.WriteLine("按 Ctrl+C 退出。");

            await monitor.RunAsync(cts.Token);
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
        }

        return 0;
    }

    private static async Task<int> RunNetworkMonitorModeAsync(
        string[] args, bool markerPreview = false)
    {
        uint mihomoProcessId = 0;

        if (markerPreview)
        {
            IReadOnlyList<WindowsTcpConnection> initialSockets =
                WindowsTcpConnectionTable.GetConnections();

            string controller = GetOption(args, "--controller") ??
                "http://127.0.0.1:9097";

            mihomoProcessId = ResolveMihomoProcessId(
                controller,
                initialSockets,
                GetOption(args, "--mihomo-pid"));

            Console.WriteLine(
                $"动态目标识别已启用：仅处理 PID={mihomoProcessId} 拥有的 TCP 连接。");
            Console.WriteLine(
                "捕获范围为出站 IPv4 TCP SYN / 目标端口 8200；目标 IP 不再硬编码。");
        }

        using CancellationTokenSource cts = new();

        ConsoleCancelEventHandler cancelHandler = (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            cts.Cancel();
        };

        Console.CancelKeyPress += cancelHandler;

        try
        {
            using WinDivertNetworkMonitor monitor = new();

            Console.WriteLine(markerPreview
                ? "开始被动 SYN 标记预览；只修改内存副本，不阻断、不注入报文。"
                : "开始被动监听出站 IPv4 TCP 初始 SYN。");
            Console.WriteLine("原始网络报文不会被修改；按 Ctrl+C 退出。");
            Console.WriteLine("按 Ctrl+C 退出。");

            await monitor.RunAsync(networkEvent =>
            {
                if (markerPreview)
                {
                    if (!IsMihomoOwnedSocket(networkEvent, mihomoProcessId))
                        return;

                    TcpSynMarkResult status = TcpSynMarker.TryMark(
                        networkEvent.PacketBytes,
                        out byte[] markedPacket);

                    Console.WriteLine(
                        $"{networkEvent.CapturedAtUtc:O} " +
                        $"{networkEvent.SourceAddress}:{networkEvent.SourcePort} -> " +
                        $"{networkEvent.DestinationAddress}:{networkEvent.DestinationPort} " +
                        $"Flags=0x{networkEvent.TcpFlags:X2} " +
                        $"Marker={status} " +
                        $"Length={networkEvent.PacketBytes.Length}->{markedPacket.Length} " +
                        $"OptionsBefore={networkEvent.TcpOptionsHex} " +
                        $"OptionsAfter={GetTcpOptionsHex(markedPacket)}");
                }
                else
                {
                    Console.WriteLine(
                        $"{networkEvent.CapturedAtUtc:O} " +
                        $"{networkEvent.SourceAddress}:{networkEvent.SourcePort} -> " +
                        $"{networkEvent.DestinationAddress}:{networkEvent.DestinationPort} " +
                        $"Flags=0x{networkEvent.TcpFlags:X2} " +
                        $"TcpHeaderLength={networkEvent.TcpHeaderLength} " +
                        $"Options={networkEvent.TcpOptionsHex}");
                }
            }, cts.Token);
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
        }

        return 0;
    }

    private static bool IsMihomoOwnedSocket(
        WinDivertNetworkEvent networkEvent,
        uint mihomoProcessId)
    {
        IReadOnlyList<WindowsTcpConnection> sockets =
            WindowsTcpConnectionTable.GetConnections();

        return sockets.Any(socket =>
            socket.ProcessId == mihomoProcessId &&
            (socket.State == 3 || socket.State == 5 || socket.State == 8) &&
            socket.LocalPort == networkEvent.SourcePort &&
            socket.RemotePort == networkEvent.DestinationPort &&
            AddressEquals(socket.RemoteAddress, networkEvent.DestinationAddress) &&
            (IsWildcardAddress(socket.LocalAddress) ||
             AddressEquals(socket.LocalAddress, networkEvent.SourceAddress)));
    }

    private static bool AddressEquals(IPAddress left, IPAddress right)
    {
        if (left.IsIPv4MappedToIPv6)
            left = left.MapToIPv4();

        if (right.IsIPv4MappedToIPv6)
            right = right.MapToIPv4();

        return left.Equals(right);
    }

    private static string GetTcpOptionsHex(byte[] packet)
    {
        if (packet.Length < 20 || (packet[0] >> 4) != 4)
            return "";

        int ipHeaderLength = (packet[0] & 0x0F) * 4;
        if (ipHeaderLength < 20 || packet.Length < ipHeaderLength + 20)
            return "";

        int tcpHeaderLength = (packet[ipHeaderLength + 12] >> 4) * 4;
        if (tcpHeaderLength < 20 ||
            tcpHeaderLength > 60 ||
            packet.Length < ipHeaderLength + tcpHeaderLength)
        {
            return "";
        }

        int optionsLength = tcpHeaderLength - 20;
        return optionsLength == 0
            ? ""
            : Convert.ToHexString(
                packet.AsSpan(ipHeaderLength + 20, optionsLength));
    }

    private static async Task<int> RunFlowMonitorModeAsync(string[] args)
    {
        string? processIdText = GetOption(args, "--mihomo-pid");
        if (!uint.TryParse(processIdText, out uint processId) || processId == 0)
            throw new ArgumentException("--flow-monitor 必须同时指定有效的 --mihomo-pid。");

        using CancellationTokenSource cts = new();
        ConsoleCancelEventHandler cancelHandler = (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            cts.Cancel();
        };

        Console.CancelKeyPress += cancelHandler;

        try
        {
            using WinDivertFlowMonitor monitor = new(processId);
            Console.WriteLine($"开始被动监听 Mihomo TCP FLOW ESTABLISHED/DELETED 事件，PID={processId}。");
            Console.WriteLine("FLOW 层事件不可阻断、不可注入；按 Ctrl+C 退出。");

            await monitor.RunAsync(flowEvent =>
            {
                Console.WriteLine(
                    $"{flowEvent.ObservedAtUtc:O} {flowEvent.EventType} " +
                    $"PID={flowEvent.ProcessId} Endpoint={flowEvent.EndpointId} " +
                    $"Parent={flowEvent.ParentEndpointId} " +
                    $"{flowEvent.LocalAddress}:{flowEvent.LocalPort} -> " +
                    $"{flowEvent.RemoteAddress}:{flowEvent.RemotePort} " +
                    $"Protocol={flowEvent.Protocol} QPC={flowEvent.NativeTimestampQpc}");
            }, cts.Token);
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
        }

        return 0;
    }

    private static async Task<int> RunSocketMonitorModeAsync(string[] args)
    {
        string? processIdText = GetOption(args, "--mihomo-pid");
        if (!uint.TryParse(processIdText, out uint processId) || processId == 0)
            throw new ArgumentException("--socket-monitor 必须同时指定有效的 --mihomo-pid。");

        using CancellationTokenSource cts = new();
        ConsoleCancelEventHandler cancelHandler = (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            cts.Cancel();
        };

        Console.CancelKeyPress += cancelHandler;

        try
        {
            using WinDivertSocketMonitor monitor = new(processId);
            Console.WriteLine($"开始监听 Mihomo TCP SOCKET CONNECT/CLOSE 事件，PID={processId}。");
            Console.WriteLine("当前仅接收事件，不修改报文；按 Ctrl+C 退出。");

            await monitor.RunAsync(socketEvent =>
            {
                Console.WriteLine(
                    $"{socketEvent.CapturedAtUtc:O} {socketEvent.EventType} " +
                    $"PID={socketEvent.ProcessId} Endpoint={socketEvent.EndpointId} " +
                    $"Parent={socketEvent.ParentEndpointId} " +
                    $"{socketEvent.LocalAddress}:{socketEvent.LocalPort} -> " +
                    $"{socketEvent.RemoteAddress}:{socketEvent.RemotePort} " +
                    $"Protocol={socketEvent.Protocol} QPC={socketEvent.NativeTimestampQpc}");
            }, cts.Token);
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
        }

        return 0;
    }

    private static uint ResolveMihomoProcessId(
        string controller,
        IReadOnlyCollection<WindowsTcpConnection> windowsSockets,
        string? explicitProcessId)
    {
        if (!string.IsNullOrWhiteSpace(explicitProcessId))
        {
            if (uint.TryParse(explicitProcessId, out uint parsedProcessId) &&
                parsedProcessId > 0)
            {
                return parsedProcessId;
            }

            throw new ArgumentException("--mihomo-pid 必须是有效的正整数 PID。");
        }

        if (!Uri.TryCreate(controller, UriKind.Absolute, out Uri? uri))
            throw new ArgumentException("无法解析 Mihomo Controller 地址。");

        bool isLocalhost = string.Equals(
            uri.Host, "localhost", StringComparison.OrdinalIgnoreCase);

        IPAddress? controllerAddress = null;
        if (!isLocalhost &&
            (!IPAddress.TryParse(uri.Host, out controllerAddress) ||
             !IPAddress.IsLoopback(controllerAddress)))
        {
            throw new InvalidOperationException(
                "自动识别 Mihomo PID 仅支持本机回环 Controller；远程 Controller 请使用 --mihomo-pid。");
        }

        int controllerPort = uri.IsDefaultPort
            ? (uri.Scheme == Uri.UriSchemeHttps ? 443 : 80)
            : uri.Port;

        uint[] listenerProcessIds = windowsSockets
            .Where(socket =>
                socket.State == 2 &&
                socket.LocalPort == controllerPort &&
                socket.ProcessId > 0 &&
                (IsWildcardAddress(socket.LocalAddress) ||
                 (isLocalhost
                     ? IPAddress.IsLoopback(socket.LocalAddress)
                     : socket.LocalAddress.Equals(controllerAddress))))
            .Select(socket => socket.ProcessId)
            .Distinct()
            .ToArray();

        if (listenerProcessIds.Length == 1)
            return listenerProcessIds[0];

        if (listenerProcessIds.Length == 0)
        {
            throw new InvalidOperationException(
                $"未找到监听 {uri.Host}:{controllerPort} 的本机 TCP 进程；请使用 --mihomo-pid 显式指定。");
        }

        throw new InvalidOperationException(
            $"Controller 端口 {controllerPort} 对应多个监听 PID，请使用 --mihomo-pid 显式指定。");
    }

    private static bool IsWildcardAddress(IPAddress address)
    {
        return address.Equals(IPAddress.Any) ||
            address.Equals(IPAddress.IPv6Any);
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
