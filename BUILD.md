# CakeNet 0.12.0-preview.1 开发与验证

Windows x64，[.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) 10.0.405（global.json 允许同功能带的新补丁），Microsoft Edge WebView2 运行时。首次构建需要 NuGet、GitHub、Go 官方下载与模块代理。构建脚本只在工作区解压 Go 1.27.5，不修改系统 PATH。程序自包含发布，固定的 Xray 归档、内核和 Wintun 二进制会校验散列并复核 Wintun 签名。

在项目根目录打开 PowerShell。建议先使用暂存目录，以免覆盖正在运行的版本。Windows 预览版内置 .NET 10.0.16 运行时。构建脚本不会为你修改 Windows 的网络设置。

```powershell
.\build.ps1 -Test -Stage -Mac
dotnet run --project Checks -- --protected
dotnet run --project Checks -- --split --browser
dotnet run --project Checks -- --latency
dotnet run --project Checks -- --mesh
dotnet run --project Checks -- --embedded
.\NativeLink\build.ps1 -Test -Mac -Stage
dotnet run --project Checks -- --ssh-cross
node .\work\tools\check-macos.cjs
dotnet run --project Checks -- --browser
dotnet build FlowRoute.sln
.\FlowRoute\bin\Debug\net10.0-windows\win-x64\CakeNet.exe --capture
```

- 第一条命令执行 Windows 和 Go 的常规测试、真实的本机进程间测试及两个平台的构建。后续命令用于单项检查。选择 `-Mac` 会构建 Mac 的两个架构并生成通用程序。选择 `-Stage` 会输出到 `out/candidate/<版本>`，省略时输出到 `dist/<版本>`。Windows 包在该目录，Mac 包在 `macOS` 子目录。各目录有单独的 SHA256SUMS.txt。
- Windows 依赖 .NET 10.0.405 同功能带、WebView2、固定散列的 Xray 和 Wintun。Mac 交叉构建需要 Go 1.27.5，使用 [Go 支持的 macOS 13 及以上版本](https://go.dev/wiki/MinimumRequirements#macos-née-os-x-aka-darwin)。两个发布包只含预先指定的文件。Mac 包不含 Windows 核心或个人配置。
- 只做浏览器测试时，可在 `work/tools` 运行 `npm ci --ignore-scripts` 安装锁定的开发依赖。浏览器测试需要现有 Edge 或 Chrome。先构建 `NativeLink/build.ps1 -Test` 的专用测试程序，在根目录运行 `node work/tools/check-macos.cjs`。使用 Mac 控制页真实资源和会话服务器，配合模拟物理网络、临时设备、回环站点和独立 Chromium 窗口，检查双向配对、拒绝错误输入、登录、重定向、窗口隔离和撤销。测试不操作真实剪贴板。
- `--capture` 仅 Debug 可用。它使用独立的数据目录、模拟设备和真实 WebView2。在 `work/qa/ui-result.txt` 检查新的时间戳和末行 ALL PASSED。网页窗口检查通过本地 TCP 站点验证 InPrivate 登录、Cookie、同源和跨站拦截。不要把整个测试目录提交到 GitHub。
- 可选的跨进程登录测试需要先构建 Debug 客户端并准备 Go 环境。它会在回环网络中启动两台模拟设备和真实 WebView2，在绑定浏览器之前与之后分别检查无关进程无法使用网页入口。它会更新同一个界面测试报告，请与完整的 `--capture` 分开运行。

```powershell
dotnet build FlowRoute
Push-Location NativeLink
try {
    $env:CAKENET_TEST_WEBVIEW = '1'
    go test -mod=readonly -count=1 -run '^TestWebViewGatedLogin专用 Go 测试子进程，核对管道所有者、独立互联、SSH 和内网页面，在有无回环 Xray 的情况下分别验证。不会创建系统 TUN、安装过滤规则或连接实际内网。仅在本机明确允许时运行可选的 `--read-local` 与 `--read-orca` 等读取本机状态的测试。
- Release 版本把桌面程序的源码目录映射为固定的 `/_/FlowRoute`，Go 使用 `-trimpath`。制作公开版本前应独立复核依赖、签名、许可、包内容和校验值。Windows 未签名，Mac 未经 Apple Developer ID 签名与公证。

## 程序边界

- 主界面从受限的本地来源加载，只保留开启代理与关闭代理两个入口。历史 Relay 与代理选择逻辑只用于兼容性或本机测试，不提供系统代理接管或独立应用启动入口。分流在受保护的 TUN 配置中完成。旧版本的代理恢复记录仍可在启动时处理。
- Catalog 与 V2Database 负责 DPAPI 库、只读导入、订阅合并及分组链路。受保护的连接仅接受由 NodeSpec 和 NodePath 重建的配置。用户原始 Xray JSON、管理接口和任意可执行文件路径不能传入特权内核。只有规则匹配所需的应用路径会出现在规则中。
- Controller.StartProtected 在启动时检查冲突，固定首跳 IPv4 地址并保留主机名。域名型首跳只使用连接到固定 IPv4 的 HTTPS 查询。检查通过后，用提升权限的专用进程托管内核。双方核对管道两端进程，凭据只经限当前用户的管道和内核标准输入下发，序列化传输缓冲区用后清零。临时内核目录限制为管理员和 SYSTEM。
- TunnelPlan 使用 [Xray TUN 与 WFP 配置](https://xtls.github.io/en/config/inbounds/tun.html)。全部代理没有直连出站。TrafficGuard 独立持有 [动态 WFP 会话](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0)，使用 [入站和出站传输层条件](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer)。启动和故障状态只安装临时阻止规则。按需分流与批准的设备服务分别使用受限软许可。按事务切换启动、正常连接和故障限制，保留回环、DHCP 和邻居发现。全部代理时保留 TUN 的 IPv4 和固定的首跳端点。开启设备直连时 Xray 与保护进程分担私有 IPv4 的阻止规则。主程序、保护进程或 Windows 过滤服务退出时，临时限制不能持续。
- 专用网卡和默认路由、防护规则读回以及 DNS 应答必须通过验证。运行中定期检查，连接中断时关闭 CakeNet 内置检测窗口并提示用户。检测站点从固定 ID 选择，采用与主界面隔离的 InPrivate 配置，遵循 [Microsoft WebView2 安全建议](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/security)。禁止网页调用本机桥接、下载、外部协议和弹出窗口。默认浏览器仅由用户单独点击打开。
- 订阅默认手动更新，开启代理时所有更新在专用网络内进行。测试延迟只允许代理关闭时启动，最多同时发送 6 个请求。每批最多 24 个回环入口，每个入口只允许测试主机和端口。

## 按需代理

- 真实地址使用同一节点上的[加密 DNS](https://xtls.github.io/en/config/dns.html)。按需代理允许 Xray 在进程内复用有效记录，关闭过期应答。仅匹配 `full:example.com` 的解析器关闭缓存，配置 `skipFallback` 和 `finalQuery`，避免普通查询使用探测连接或探测失败后命中其他缓存。启动时可并行查询一次 `example.net` 来预热普通解析器的 HTTPS 连接，结果不参与就绪判断。全部代理沿用单一无缓存解析器。
- `Checks/SplitDnsCacheTests.cs` 使用 .NET SDK 自带的 ASP.NET Core，仅在测试进程的回环地址提供 HTTP/2 模拟解析服务。检查连接复用、查询次数、过期刷新、重启清空、临时地址以及检查失败的行为。模拟服务不用真实证书，不更改系统信任或 DNS 设置。正式版只允许固定的 HTTPS 解析地址。
- 每个场景的 SplitProfile 保存启用状态、清单 ID 与独立的自定义规则。未选择时，旧的出口不会自动转换为本地直连。提升进程只接受有限的内置 ID 和经过二次验证的规则字段。SplitPolicy 按同一顺序生成 [Xray 路由](https://xtls.github.io/en/config/routing.html)和本机预览结果。每个阶段的相邻同类决策合并后输出，规则优先级不变。应用规则匹配真实联网的进程名或完整路径。无法识别进程时使用节点。预览以输入的单个目标作为依据，不会关联浏览器复用的实际连接。
- 默认出站是拒绝。只有按需模式会生成一个强制 IPv4 的 freedom 出站。站点判断使用可见的 HTTP、TLS、QUIC 主机名。为选中的系统 DNS 查询保留 198.19.0.0/16 的临时地址映射，如能从握手恢复旧缓存中的主机名，就重新按域名匹配。无法识别的临时地址禁止出站。普通站点的真实地址只向通过节点连接的加密解析服务查询，example.com 的就绪探测不使用临时映射。普通应用自带的加密解析仍可能按规则走本地。与保留段冲突时拒绝启动。
- 先验证专用网卡、节点和加密 DNS，再以事务载入分流保护条件。TrafficGuard 在 IPv4 ALE 连接层按本次解压且核验的核心映像 ID、物理接口和 TCP 或 UDP 限制例外。该例外按 [WFP 仲裁规则](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)使用软许可，不设置 CLEAR_ACTION_RIGHT。除用户另行确认的单台服务器查询外，传输层继续限制 IPv6、外部 53/853、设备专用地址、临时地址及非必要协议。Xray 保留原生防泄露设置。已核验的设备、回环、地址获取与邻居发现按原有流程处理。受保护连接运行时复核原接口和设备路由。没有创建持久防火墙规则。
- 网站来自 [v2fly/domain-list-community 的固定版本](https://github.com/v2fly/domain-list-community/tree/4cd51a28285acfbbc095d6e1d92dd625b9e365f0)。常规构建直接嵌入 FlowRoute/Core/SiteLists.txt。可从[固定归档](https://codeload.github.com/v2fly/domain-list-community/zip/4cd51a28285acfbbc095d6e1d92dd625b9e365f0)下载到本机，执行下方脚本复现清单和 MIT 声明。脚本先校验 SHA-256，只读取指定条目的纯文本，拒绝关键词、上游正则和引用语法。更新版本须复核来源、筛选和使用许可。运行时不从 GitHub 拉取规则。

```powershell
.\work\tools\Build-DomainLists.ps1 -Archive .\domain-list-community.zip
```

## 设备互联

- `NativeLink` 负责设备身份、单对单 TLS 1.3、服务授权和通道。只使用 Go 标准库的 [crypto/tls](https://pkg.go.dev/crypto/tls#Config) 与 [crypto/x509](https://pkg.go.dev/crypto/x509) 验证证书。双方交换公钥证书，分别固定叶证书并要求对端证明持有匹配私钥。设备握手要求指定 ALPN 和双方证书链验证。Windows 使用 DPAPI，Mac 使用登录钥匙串。私钥不会进入配对码或交给页面。
- Windows 主动连接一个确认过的 IPv4 和 TCP 48531。Mac 在选定物理网络的私有地址接收。无设备目录、第三方登录、NAT 映射或备用中继。掉线采用带随机抖动的退避重试。连接恢复后重新认证并读取服务目录。网络层不会重发已经提交的登录请求。
- 每条业务流只能按随机服务标识请求一个本地预先批准的处理器。私网目标仅由提供端决定。撤销、超时和退出会终止相应处理器。传输层采用 smux v2，限制并发、缓冲和控制帧大小。网页、Orca 和 SSH 各自使用独立的数据流。
- Windows 私网连接经过父进程拥有的管道，双向检查 PID。桌面侧独占源端口，固定物理网卡、源地址、批准的内网 IPv4 和端口。仅在按需代理显式打开设备直连后，保护进程才注册临时设备、站点、SSH 和单次内网 DNS 的受限许可。严格模式不允许此类请求，保留完整的 IPv4、IPv6 和 DNS 阻止策略。动态许可与启动网络比对，设备和 SSH 租约各 15 秒，内网 DNS 不可续期且最长 5 秒。
- 普通解析走原有策略。经明确同意的单一主机名可以向选定内网 DNS 查询。混合结果或多个不同地址需要手工确认。对外提供的网页服务只拨号到固定私网终点。HTTP 检查请求格式和 Host。HTTPS 检查 CONNECT 目标和 ClientHello 的主机名，浏览器与原站直接完成 TLS 握手。它只限制目的主机和端口，不能检查加密后的 URL 路径。请复核[浏览器代理规则](https://chromium.googlesource.com/chromium/src/+/HEAD/net/docs/proxy.md)和[直连风险](docs/DIRECT.md)。
- Mac 通过 AppKit 菜单栏控制。浏览器控制页只监听随机本机端口，限制 Host、Origin、单次凭据、会话、请求长度、内容类型和动作。仅在控制页明确授权后才开启设备监听或共享。网页使用单独的临时 Chromium 窗口。通过系统签名检查后再启动。两端都按回环 TCP 连接的进程归属校验浏览器及其网络子进程。系统登录和 Orca 仍由原应用授权。Windows 站点窗口不提供原生消息桥接。
- 编译脚本检查两个平台的实际依赖，并从锁定的模块生成第三方声明。打包工具只处理项目图标、固定文档和两个 Mac 可执行文件。重新读取 Universal 2 的两个架构与输入逐字节核对，并验证归档的 Unix 权限和每项内容。

## 实机验收边界

自动验证不能代替管理员权限下的 Windows 联网测试。请在可回滚且获准的 Windows 环境核对以下场景。

1. 取消 UAC、其他代理已启动或保护条件不满足时，验证首页状态与系统网络一致。
2. 使用「全部代理」分别在仅 IPv4 和双栈 Wi-Fi 上开启连接，验证物理接口只能观察到预期节点连接、首跳准备流量及必要链路控制通信。检查系统和浏览器的 DNS、IPv6、WebRTC，核对网站展示的出口。
3. 在受控环境模拟节点停机、网络切换、代理内核退出，确认没有自动改走默认网络，内置检测窗口关闭。明确区分内核与独立保护进程的生命周期。
4. 主动关闭及正常退出后核对专用网卡、路由、DNS 与临时过滤规则是否撤销，第三方软件设置是否保持不变。系统重启或保护进程意外终止时，不能依赖动态规则持续阻断。
5. 在按需代理中单独启用设备直连，分别先运行代理、先建立互联。检查网页、SSH、Orca 及代理出口。确认单次内网 DNS 查询与网页、SSH 各用独立授权。撤销一项后其余项应可继续。全部代理和设备直连关闭时，确认没有收到私网许可。
6. 使用获准的测试站点，分别核对证书、交互式登录、拒绝错误域名、主动撤销、睡眠、换网与网络不可达。未能直连时检查没有出现第三方交换流量。Mac 端还需按[真机验收清单](docs/MACOS.md)验证菜单栏、钥匙串、浏览器签名、系统权限、Orca 和 SSH。
 .
} finally {
    Remove-Item Env:CAKENET_TEST_WEBVIEW -ErrorAction SilentlyContinue
    Pop-Location
}
```

- 在已配置兼容 C 编译器的环境中，可从 `NativeLink` 运行 [Go 数据竞争检测](https://go.dev/doc/articles/race_detector)命令 `go test -mod=readonly -race -shuffle=on -count=8 -timeout=290s ./...`。运行时需启用 cgo。正式构建仍使用纯 Go，不包含测试工具。
- 在 Mac 从 `NativeLink` 运行 `go test -mod=readonly -count=1 ./...` 会额外检查当前进程的真实路径、回环连接归属和系统签名检查。仅交叉编译时，这些系统行为不算通过真机验证。
- `--ssh-cross` 启动专用 Go 测试子进程，核对管道所有者、独立互联、SSH 和内网页面，在有无回环 Xray 的情况下分别验证。不会创建系统 TUN、安装过滤规则或连接实际内网。仅在本机明确允许时运行可选的 `--read-local` 与 `--read-orca` 等读取本机状态的测试。
- Release 版本把桌面程序的源码目录映射为固定的 `/_/FlowRoute`，Go 使用 `-trimpath`。制作公开版本前应独立复核依赖、签名、许可、包内容和校验值。Windows 未签名，Mac 未经 Apple Developer ID 签名与公证。

## 程序边界

- 主界面从受限的本地来源加载，只保留开启代理与关闭代理两个入口。历史 Relay 与代理选择逻辑只用于兼容性或本机测试，不提供系统代理接管或独立应用启动入口。分流在受保护的 TUN 配置中完成。旧版本的代理恢复记录仍可在启动时处理。
- Catalog 与 V2Database 负责 DPAPI 库、只读导入、订阅合并及分组链路。受保护的连接仅接受由 NodeSpec 和 NodePath 重建的配置。用户原始 Xray JSON、管理接口和任意可执行文件路径不能传入特权内核。只有规则匹配所需的应用路径会出现在规则中。
- Controller.StartProtected 在启动时检查冲突，固定首跳 IPv4 地址并保留主机名。域名型首跳只使用连接到固定 IPv4 的 HTTPS 查询。检查通过后，用提升权限的专用进程托管内核。双方核对管道两端进程，凭据只经限当前用户的管道和内核标准输入下发，序列化传输缓冲区用后清零。临时内核目录限制为管理员和 SYSTEM。
- TunnelPlan 使用 [Xray TUN 与 WFP 配置](https://xtls.github.io/en/config/inbounds/tun.html)。全部代理没有直连出站。TrafficGuard 独立持有 [动态 WFP 会话](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0)，使用 [入站和出站传输层条件](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer)。启动和故障状态只安装临时阻止规则。按需分流与批准的设备服务分别使用受限软许可。按事务切换启动、正常连接和故障限制，保留回环、DHCP 和邻居发现。全部代理时保留 TUN 的 IPv4 和固定的首跳端点。开启设备直连时 Xray 与保护进程分担私有 IPv4 的阻止规则。主程序、保护进程或 Windows 过滤服务退出时，临时限制不能持续。
- 专用网卡和默认路由、防护规则读回以及 DNS 应答必须通过验证。运行中定期检查，连接中断时关闭 CakeNet 内置检测窗口并提示用户。检测站点从固定 ID 选择，采用与主界面隔离的 InPrivate 配置，遵循 [Microsoft WebView2 安全建议](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/security)。禁止网页调用本机桥接、下载、外部协议和弹出窗口。默认浏览器仅由用户单独点击打开。
- 订阅默认手动更新，开启代理时所有更新在专用网络内进行。测试延迟只允许代理关闭时启动，最多同时发送 6 个请求。每批最多 24 个回环入口，每个入口只允许测试主机和端口。

## 按需代理

- 真实地址使用同一节点上的[加密 DNS](https://xtls.github.io/en/config/dns.html)。按需代理允许 Xray 在进程内复用有效记录，关闭过期应答。仅匹配 `full:example.com` 的解析器关闭缓存，配置 `skipFallback` 和 `finalQuery`，避免普通查询使用探测连接或探测失败后命中其他缓存。启动时可并行查询一次 `example.net` 来预热普通解析器的 HTTPS 连接，结果不参与就绪判断。全部代理沿用单一无缓存解析器。
- `Checks/SplitDnsCacheTests.cs` 使用 .NET SDK 自带的 ASP.NET Core，仅在测试进程的回环地址提供 HTTP/2 模拟解析服务。检查连接复用、查询次数、过期刷新、重启清空、临时地址以及检查失败的行为。模拟服务不用真实证书，不更改系统信任或 DNS 设置。正式版只允许固定的 HTTPS 解析地址。
- 每个场景的 SplitProfile 保存启用状态、清单 ID 与独立的自定义规则。未选择时，旧的出口不会自动转换为本地直连。提升进程只接受有限的内置 ID 和经过二次验证的规则字段。SplitPolicy 按同一顺序生成 [Xray 路由](https://xtls.github.io/en/config/routing.html)和本机预览结果。每个阶段的相邻同类决策合并后输出，规则优先级不变。应用规则匹配真实联网的进程名或完整路径。无法识别进程时使用节点。预览以输入的单个目标作为依据，不会关联浏览器复用的实际连接。
- 默认出站是拒绝。只有按需模式会生成一个强制 IPv4 的 freedom 出站。站点判断使用可见的 HTTP、TLS、QUIC 主机名。为选中的系统 DNS 查询保留 198.19.0.0/16 的临时地址映射，如能从握手恢复旧缓存中的主机名，就重新按域名匹配。无法识别的临时地址禁止出站。普通站点的真实地址只向通过节点连接的加密解析服务查询，example.com 的就绪探测不使用临时映射。普通应用自带的加密解析仍可能按规则走本地。与保留段冲突时拒绝启动。
- 先验证专用网卡、节点和加密 DNS，再以事务载入分流保护条件。TrafficGuard 在 IPv4 ALE 连接层按本次解压且核验的核心映像 ID、物理接口和 TCP 或 UDP 限制例外。该例外按 [WFP 仲裁规则](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)使用软许可，不设置 CLEAR_ACTION_RIGHT。除用户另行确认的单台服务器查询外，传输层继续限制 IPv6、外部 53/853、设备专用地址、临时地址及非必要协议。Xray 保留原生防泄露设置。已核验的设备、回环、地址获取与邻居发现按原有流程处理。受保护连接运行时复核原接口和设备路由。没有创建持久防火墙规则。
- 网站来自 [v2fly/domain-list-community 的固定版本](https://github.com/v2fly/domain-list-community/tree/4cd51a28285acfbbc095d6e1d92dd625b9e365f0)。常规构建直接嵌入 FlowRoute/Core/SiteLists.txt。可从[固定归档](https://codeload.github.com/v2fly/domain-list-community/zip/4cd51a28285acfbbc095d6e1d92dd625b9e365f0)下载到本机，执行下方脚本复现清单和 MIT 声明。脚本先校验 SHA-256，只读取指定条目的纯文本，拒绝关键词、上游正则和引用语法。更新版本须复核来源、筛选和使用许可。运行时不从 GitHub 拉取规则。

```powershell
.\work\tools\Build-DomainLists.ps1 -Archive .\domain-list-community.zip
```

## 设备互联

- `NativeLink` 负责设备身份、单对单 TLS 1.3、服务授权和通道。只使用 Go 标准库的 [crypto/tls](https://pkg.go.dev/crypto/tls#Config) 与 [crypto/x509](https://pkg.go.dev/crypto/x509) 验证证书。双方交换公钥证书，分别固定叶证书并要求对端证明持有匹配私钥。设备握手要求指定 ALPN 和双方证书链验证。Windows 使用 DPAPI，Mac 使用登录钥匙串。私钥不会进入配对码或交给页面。
- Windows 主动连接一个确认过的 IPv4 和 TCP 48531。Mac 在选定物理网络的私有地址接收。无设备目录、第三方登录、NAT 映射或备用中继。掉线采用带随机抖动的退避重试。连接恢复后重新认证并读取服务目录。网络层不会重发已经提交的登录请求。
- 每条业务流只能按随机服务标识请求一个本地预先批准的处理器。私网目标仅由提供端决定。撤销、超时和退出会终止相应处理器。传输层采用 smux v2，限制并发、缓冲和控制帧大小。网页、Orca 和 SSH 各自使用独立的数据流。
- Windows 私网连接经过父进程拥有的管道，双向检查 PID。桌面侧独占源端口，固定物理网卡、源地址、批准的内网 IPv4 和端口。仅在按需代理显式打开设备直连后，保护进程才注册临时设备、站点、SSH 和单次内网 DNS 的受限许可。严格模式不允许此类请求，保留完整的 IPv4、IPv6 和 DNS 阻止策略。动态许可与启动网络比对，设备和 SSH 租约各 15 秒，内网 DNS 不可续期且最长 5 秒。
- 普通解析走原有策略。经明确同意的单一主机名可以向选定内网 DNS 查询。混合结果或多个不同地址需要手工确认。对外提供的网页服务只拨号到固定私网终点。HTTP 检查请求格式和 Host。HTTPS 检查 CONNECT 目标和 ClientHello 的主机名，浏览器与原站直接完成 TLS 握手。它只限制目的主机和端口，不能检查加密后的 URL 路径。请复核[浏览器代理规则](https://chromium.googlesource.com/chromium/src/+/HEAD/net/docs/proxy.md)和[直连风险](docs/DIRECT.md)。
- Mac 通过 AppKit 菜单栏控制。浏览器控制页只监听随机本机端口，限制 Host、Origin、单次凭据、会话、请求长度、内容类型和动作。仅在控制页明确授权后才开启设备监听或共享。网页使用单独的临时 Chromium 窗口。系统登录和 Orca 仍由原应用授权。Windows 站点窗口不提供原生消息桥接。
- 编译脚本检查两个平台的实际依赖，并从锁定的模块生成第三方声明。打包工具只处理项目图标、固定文档和两个 Mac 可执行文件。重新读取 Universal 2 的两个架构与输入逐字节核对，并验证归档的 Unix 权限和每项内容。

## 实机验收边界

自动验证不能代替管理员权限下的 Windows 联网测试。请在可回滚且获准的 Windows 环境核对以下场景。

1. 取消 UAC、其他代理已启动或保护条件不满足时，验证首页状态与系统网络一致。
2. 使用「全部代理」分别在仅 IPv4 和双栈 Wi-Fi 上开启连接，验证物理接口只能观察到预期节点连接、首跳准备流量及必要链路控制通信。检查系统和浏览器的 DNS、IPv6、WebRTC，核对网站展示的出口。
3. 在受控环境模拟节点停机、网络切换、代理内核退出，确认没有自动改走默认网络，内置检测窗口关闭。明确区分内核与独立保护进程的生命周期。
4. 主动关闭及正常退出后核对专用网卡、路由、DNS 与临时过滤规则是否撤销，第三方软件设置是否保持不变。系统重启或保护进程意外终止时，不能依赖动态规则持续阻断。
5. 在按需代理中单独启用设备直连，分别先运行代理、先建立互联。检查网页、SSH、Orca 及代理出口。确认单次内网 DNS 查询与网页、SSH 各用独立授权。撤销一项后其余项应可继续。全部代理和设备直连关闭时，确认没有收到私网许可。
6. 使用获准的测试站点，分别核对证书、交互式登录、拒绝错误域名、主动撤销、睡眠、换网与网络不可达。未能直连时检查没有出现第三方交换流量。Mac 端还需按[真机验收清单](docs/MACOS.md)验证菜单栏、钥匙串、浏览器签名、系统权限、Orca 和 SSH。
