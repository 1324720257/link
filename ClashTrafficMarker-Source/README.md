# ClashTrafficMarker

Windows 10/11 x64 用户态代理配置发现与 Mihomo 运行时连接采集工具。

## 环境

- Windows 10/11 x64
- .NET 8 SDK
- NuGet 可访问

## 编译

在项目根目录执行：

```powershell
dotnet restore
dotnet build -c Release
```

## 第一阶段：扫描本地配置

```powershell
dotnet run --project .\src\ClashTrafficMarker -- --output .\output\proxy-nodes.json
```

指定目录：

```powershell
dotnet run --project .\src\ClashTrafficMarker -- --root "D:\ClashData" --output ".\output\proxy-nodes.json"
```

第一阶段只解析 YAML 中 `proxies:` 下的静态节点，不代表节点当前正在使用。输出不包含节点密码、UUID、订阅 URL 或其他认证字段。

## 第二阶段：Mihomo Runtime API

使用 Mihomo External Controller 的完整 HTTP/HTTPS 地址。Secret 在运行时交互输入，不通过命令行传递，也不会写入运行时 JSON。

```powershell
dotnet run --project .\src\ClashTrafficMarker -- --runtime --controller "http://127.0.0.1:9097"
```

也可以不传 `--controller`，程序会交互询问地址。

可指定输出文件：

```powershell
dotnet run --project .\src\ClashTrafficMarker -- --runtime --controller "http://127.0.0.1:9097" --runtime-output ".\output\runtime-state.json"
```

第二阶段依次读取：

- `GET /version`
- `GET /proxies`
- `GET /connections`

运行时 JSON 保留 Mihomo 返回的代理/策略组对象，以及 TCP、UDP 全部活动连接的 metadata、chains、rule、流量计数等信息。

## 第三阶段：Windows TCP Socket 关联

运行时采集时同步读取 Windows IPv4/IPv6 TCP Owner-PID 表，并将 Mihomo TCP 连接与本机 Socket 做关联：

- 首选四元组匹配：Mihomo `sourceIP:sourcePort` 对应 Windows Socket 的本地端点，Mihomo `inboundIP:inboundPort` 对应 Windows Socket 的远端端点。
- 四元组完整匹配后，读取 Windows PID、进程名和可执行文件路径。
- 目前允许 `ESTABLISHED` 和 `CLOSE_WAIT` 状态参与关联；关联结果中的 `TcpState` 保留 Windows 实际状态，不会将 `CLOSE_WAIT` 伪装成 `ESTABLISHED`。
- 如果 Mihomo 未提供入站端点，只允许唯一的本地端点匹配，并标记为 `PartialMatch`，不计入完整匹配。
- 入站端点存在但四元组不一致时，不会仅凭源端口猜测进程。
- UDP 连接继续保留在运行时数据中，但本阶段跳过 Socket 关联。

关联结果写入每条连接的 `WindowsAssociation` 字段。匹配状态包括 `Matched`、`PartialMatch`、`NotFound`、`EndpointMismatch` 和 `Ambiguous`。

为排查偶发未匹配，程序同时统计 Windows TCP Socket 的状态分布，并在未匹配/端点不一致的连接中写入 `WindowsAssociation.Diagnostic`：

- `LocalEndpointFound` / `RemoteEndpointFound`：是否找到对应本地端点/完整远端端点。
- `CandidateCount` / `CandidateTcpStates`：候选 Socket 数量及其 TCP 状态。
- `Reason`：诊断原因，例如 `LocalEndpointNotFound`、`RemoteEndpointMismatch` 或 `TcpStateFiltered`。

诊断会检查所有枚举到的 TCP 状态；目前只有 `ESTABLISHED` 和 `CLOSE_WAIT` 参与正式关联，其他状态仅用于解释未匹配原因。

## TCP/UDP 处理边界

- 连接采集阶段同时保留 TCP 和 UDP，不因协议类型过滤连接。
- 后续报文处理阶段只允许修改 TCP 报文。
- UDP 报文必须保持原样，不添加、删除或修改任何报文字段。
- 当前版本已实现只读 Windows TCP Socket 关联；尚未实现 WFP 过滤或报文修改。

## 安全边界

- Controller 地址由用户提供，不假设固定端口。
- API Secret 通过控制台隐藏输入，不写入日志或 JSON。
- 建议仅将 External Controller 绑定到可信的本机/受控网络接口。
