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

## TCP/UDP 处理边界

- 连接采集阶段同时保留 TCP 和 UDP，不因协议类型过滤连接。
- 后续报文处理阶段只允许修改 TCP 报文。
- UDP 报文必须保持原样，不添加、删除或修改任何报文字段。
- 当前版本尚未实现 Windows Socket 关联、WFP 过滤或报文修改。

## 安全边界

- Controller 地址由用户提供，不假设固定端口。
- API Secret 通过控制台隐藏输入，不写入日志或 JSON。
- 建议仅将 External Controller 绑定到可信的本机/受控网络接口。
