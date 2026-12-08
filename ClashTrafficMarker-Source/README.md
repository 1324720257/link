# ClashTrafficMarker - Phase 1

Windows 10/11 x64 用户态配置发现与协议解析原型。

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

## 扫描默认位置

```powershell
dotnet run --project .\src\ClashTrafficMarker -- --output .\output\proxy-nodes.json
```

程序仅扫描常见配置目录下的 `profiles` 子目录（存在时），不扫描 `providers` 和 `proxy_providers`：

- `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles`
- `%APPDATA%\io.github.clash-verge-rev\profiles`
- `%APPDATA%\clash-verge\profiles`
- `%USERPROFILE%\.config\mihomo\profiles`
- `%USERPROFILE%\.config\clash\profiles`
- 程序目录下的 `data\profiles`、`profiles`

## 指定目录

```powershell
dotnet run --project .\src\ClashTrafficMarker -- --root "D:\ClashData\profiles" --output ".\output\proxy-nodes.json"
```

## 输出

JSON 包含扫描时间、扫描到的 YAML 文件、包含代理定义的配置文件、代理节点和解析错误。不会输出节点密码、UUID、订阅 URL 或其他认证字段。

- `TotalFiles`：扫描到的 YAML/YML 文件数。
- `TotalConfigFiles`：包含根级 `proxies:` 节点的配置文件数。
- `TotalNodes`：提取出的节点定义数量。
- `NodeId`：节点定义 ID，包含配置文件路径；相同节点出现在不同配置文件时仍会分别保留。
- `MatchId`：连接匹配 ID，不包含配置文件路径和节点名称，用于后续关联运行时连接。相同服务器、端口和协议的节点可能具有相同 MatchId，不能单独作为唯一节点标识。

## 第一阶段边界

1. 只解析 YAML 中 `proxies:` 下的静态节点。
2. `Configured` 只表示节点定义存在于配置文件中，不代表节点当前正在使用。
3. 暂不解析 `proxy-providers` 的运行时更新状态，也不追踪代理组当前选中项。
4. 不读取/修改 Clash Verge 内部数据库，不改写原始配置。
5. 配置文件可能包含订阅凭据；程序只读取本地文件，输出不包含认证字段。
6. 协议编号是本项目的内部编号，不是 Mihomo 官方编号。

下一阶段应连接 Mihomo External Controller 的 `/proxies` 与 `/connections` API，并从活动连接中提取实际出站代理链路，再与节点定义关联。API 监听地址和 secret 应从实际运行配置读取，不能假设固定端口或无认证。
