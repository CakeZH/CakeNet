# CakeNet 0.11.0-preview.2 开发与验证

Windows x64，[.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) 10.0.405（global.json 允许同功能带的新补丁），Microsoft Edge WebView2 运行时。首次构建需要 NuGet、GitHub、Go 官方下载与模块代理。构建脚本只在工作区解压 Go 1.27.5，不修改系统 PATH。程序自包含发布，固定的 Xray 归档、内核和 Wintun 二进制会校验散列并复核 Wintun 签名。

在项目根目录打开 PowerShell。建议先使用暂存目录，以免覆盖正在运行的版本。公开预览版内置 .NET 10.0.16 运行时。构建脚本不会为你修改 Windows 的网络设置。

```powershell
.\build.ps1 -Test -Stage
dotnet run --project Checks -- --protected
dotnet run --project Checks -- --split --browser
dotnet run --project Checks -- --latency
dotnet run --project Checks -- --mesh
dotnet run --project Checks -- --embedded
.\MeshCore\build.ps1 -Test
dotnet run --project Checks -- --browser
dotnet build FlowRoute.sln
.\FlowRoute\bin\Debug\net10.0-windows\win-x64\CakeNet.exe --capture
```

- 上面的第一条命令完成构建和常规检查，后续分组命令按需执行。带 --browser 的检查需要已安装 Chrome。--capture 会异步启动桌面应用，等待 work\qa\ui-result.txt 的最后一行出现 ALL PASSED 并检查时间戳。不要把该目录发到 GitHub。
- -Stage 将程序、CakeNet-0.11.0-preview.2-win-x64.zip 和 SHA256SUMS.txt 写入 out\candidate\0.11.0-preview.2。不带 -Stage 时输出到 dist\0.11.0-preview.2。便携包采用明确的文件清单，只包含主程序、程序校验值、快速开始、手册、隐私与安全说明、原始许可和第三方声明。发布时使用版本标签生成源码包，避免混入本机资料。
- [微软 .NET 支持周期](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core)会变化。升级依赖时同步核对运行时版本、SHA-256、签名和第三方许可。
- Release 构建把桌面程序的源码路径映射到固定的 `/_/FlowRoute`，Go 构建使用 `-trimpath`。使用相同版本的编译器和相同依赖在两个独立目录发布，可比较 CakeNet.exe 和 CakeNet.Link.exe 各自的 SHA-256。压缩包内的文件时间可能不同。
- 默认检查只读取本机网络状态，连接本机回环服务。测试数据存放在 work\qa 中独立的随机目录。此目录可能含本机资料，请勿打包。
- --split 验证按需分流的场景独立性、推荐范围、域名边界、优先级、临时 DNS 映射和保护条件。测试只替换入口与两个出口为本机服务，使用固定的 Xray 完成 HTTP、TLS ClientHello、Windows 进程和 DNS 查询。--split --browser 另用隔离的 Chromium 配置加载两个 .invalid 主机，验证同页正文和资源分别命中两个出口。测试不启动 TUN，不请求提权，不更改系统网络。
- --protected 覆盖旧规则迁移、冲突检查、Xray TUN 配置校验、DoH 首跳解析模拟、DNS 真实回包、WFP 过滤条件、断线监测和检测站点白名单。将生成的真实配置的网卡和远端替换成回环测试服务后，分别观察 IPv4 应用请求、UDP 和 TCP DNS 的代理目标。不会请求提权、安装驱动或写入过滤器。
- 代理和互联的组合测试同时覆盖两种开关顺序、健康和保护暂停状态、错误网卡、出口节点、异常 DNS、IPv4 前缀全集、Win32 结构布局和模拟入站与出站。--read-mesh 额外投影当前网卡能否通过预检，模拟忽略独立手动代理的结果只来自内存，不会写注册表。
- --latency 在本机模拟 171 个节点，使用真实 Xray 和仅供测试的本机 HTTPS 服务，验证并发、排序、双跳、失败隔离、取消和端口释放。
- --mesh 使用合成设备和内存文件检查归属、地址、状态、临时选择、路由、参数、传输许可和失效处理。可选 --read-mesh 只读检查标准目录下两份 Tailscale 文件的签名、当前状态和可用路径。后者只输出数量和状态，不向设备发起测试、不传输文件、不切换网络。
- `--ssh` 检查服务器地址、物理路径、命令构造、身份和状态投影、授权范围、超时回收、独占套接字及本机命名管道。`.\MeshCore\build.ps1 -Test` 会额外生成仅供测试使用的 `work\dependencies\CakeNet.Ssh.test.exe`。`dotnet run --project Checks -- --ssh-cross` 使用它运行下方的跨进程测试，常规 `.\build.ps1 -Test` 已包含此步骤。
- 可选 `--ssh-route` 只用示例地址和本机路由表做路径选择，不建立套接字。若当前存在 CakeNetTun，会比较包含及排除该网卡后的物理路径。该检查需要受支持的单一上行网络，不能验证实际数据包、WFP 放行或服务器访问权限。
- 可选 --check-existing 以只读方式从 v2rayN 当前配置中提取出站链，使用 Xray -test 校验。--browser 使用已安装的 Chrome 和临时独立配置访问本机代理样例。
- 可选 --read-local 用于刚导入完整 v2rayN 数据的本机比较。只读验证数据库、分组、订阅、加密副本、代理链、可用首跳和生成配置。域名型首跳使用文档保留地址替代，不发起节点解析或订阅请求。已经独立编辑两个库后，内容可能不再一致。
- Debug 专用 --capture 在隔离目录中驱动真实 WebView2，使用模拟节点、延迟和设备，演练开关、故障提示、订阅编辑、规则、设备互联状态和小窗口。原生发送确认窗口使用生成的测试文本和内存模拟接收端，对比确认与取消行为。独立 InPrivate 检测窗口的验证只访问被拦截的本地测试资源。该模式禁止提升权限、访问检测站点、启动其他程序、读取剪贴板或刷新外部订阅。发布包不包含界面测试入口。
- 前端位于 FlowRoute\UI。图标源文件为 Ink、Cedar、Clay 和 Classic 的普通与小尺寸 SVG。默认以 Ink 生成 App.ico 和 CakeNet.svg。使用 npm ci 后运行 node logo.cjs 可重新生成九种尺寸的 ICO 和预览图。重新生成图标时，可在 work\tools 中安装 npm 依赖并运行 icons.cjs 和 logo.cjs，后者需要本机 Chrome。

## 程序边界

- 主界面从受限的本地来源加载，只保留开启代理与关闭代理两个入口。历史 Relay 与代理选择逻辑只用于兼容性或本机测试，不提供系统代理接管或独立应用启动入口。分流在受保护的 TUN 配置中完成。旧版本的代理恢复记录仍可在启动时处理。
- Catalog 与 V2Database 负责 DPAPI 库、只读导入、订阅合并及分组链路。受保护的连接仅接受由 NodeSpec 和 NodePath 重建的配置。用户原始 Xray JSON、管理接口和任意可执行文件路径不能传入特权内核。只有规则匹配所需的应用路径会出现在规则中。
- Controller.StartProtected 在启动时检查冲突，固定首跳 IPv4 地址并保留主机名。域名型首跳只使用连接到固定 IPv4 的 HTTPS 查询。检查通过后，用提升权限的专用进程托管内核。双方核对管道两端进程，凭据只经限当前用户的管道和内核标准输入下发，序列化传输缓冲区用后清零。临时内核目录限制为管理员和 SYSTEM。
- TunnelPlan 使用 [Xray TUN 与 WFP 配置](https://xtls.github.io/en/config/inbounds/tun.html)。全部代理没有直连出站。TrafficGuard 独立持有 [动态 WFP 会话](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0)，使用 [入站和出站传输层条件](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer)。启动和故障状态只安装临时阻止规则。正常运行时，按需分流与已确认的内网 SSH 分别使用受限软许可。按事务切换启动、正常连接和故障限制，保留回环、DHCP 和邻居发现。全部代理时保留 TUN 的 IPv4 和固定的首跳端点。Xray 与保护进程分担私有 IPv4 的阻止规则，详见下方内网 SSH 和已安装客户端的处理。主程序、保护进程或 Windows 过滤服务退出时，临时限制不能持续。
- 专用网卡和默认路由、防护规则读回以及 DNS 应答必须通过验证。运行中定期检查，连接中断时关闭 CakeNet 内置检测窗口并提示用户。检测站点从固定 ID 选择，采用与主界面隔离的 InPrivate 配置，遵循 [Microsoft WebView2 安全建议](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/security)。禁止网页调用本机桥接、下载、外部协议和弹出窗口。默认浏览器仅由用户单独点击打开。
- 订阅默认手动更新，开启代理时所有更新在专用网络内进行。测试延迟只允许代理关闭时启动，最多同时发送 6 个请求。每批最多 24 个回环入口，每个入口只允许测试主机和端口。

## 按需代理

- 每个场景的 SplitProfile 保存启用状态、清单 ID 与独立的自定义规则。未选择时，旧的出口不会自动转换为本地直连。提升进程只接受有限的内置 ID 和经过二次验证的规则字段。SplitPolicy 按同一顺序生成 [Xray 路由](https://xtls.github.io/en/config/routing.html)和本机预览结果。每个阶段的相邻同类决策合并后输出，规则优先级不变。应用规则匹配真实联网的进程名或完整路径。无法识别进程时使用节点。预览以输入的单个目标作为依据，不会关联浏览器复用的实际连接。
- 默认出站是拒绝。只有按需模式会生成一个强制 IPv4 的 freedom 出站。站点判断使用可见的 HTTP、TLS、QUIC 主机名。为选中的系统 DNS 查询保留 198.19.0.0/16 的临时地址映射，如能从握手恢复旧缓存中的主机名，就重新按域名匹配。无法识别的临时地址禁止出站。真实地址只向通过节点连接的加密解析服务查询，example.com 的就绪探测不使用临时映射。普通应用自带的加密解析仍可能按规则走本地。与保留段冲突时拒绝启动。
- 先验证专用网卡、节点和加密 DNS，再以事务载入分流保护条件。TrafficGuard 在 IPv4 ALE 连接层按本次解压且核验的核心映像 ID、物理接口和 TCP 或 UDP 限制例外。该例外按 [WFP 仲裁规则](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)使用软许可，不设置 CLEAR_ACTION_RIGHT。传输层继续限制 IPv6、外部 53/853、设备专用地址、临时地址及非必要协议。Xray 保留原生防泄露设置。已核验的设备、回环、地址获取与邻居发现按原有流程处理。受保护连接运行时复核原接口和设备路由。没有创建持久防火墙规则。
- 网站来自 [v2fly/domain-list-community 的固定版本](https://github.com/v2fly/domain-list-community/tree/4cd51a28285acfbbc095d6e1d92dd625b9e365f0)。常规构建直接嵌入 FlowRoute/Core/SiteLists.txt。可从[固定归档](https://codeload.github.com/v2fly/domain-list-community/zip/4cd51a28285acfbbc095d6e1d92dd625b9e365f0)下载到本机，执行下方脚本复现清单和 MIT 声明。脚本先校验 SHA-256，只读取指定条目的纯文本，拒绝关键词、上游正则和引用语法。更新版本须复核来源、筛选和使用许可。运行时不从 GitHub 拉取规则。

```powershell
.\work\tools\Build-DomainLists.ps1 -Archive .\domain-list-community.zip
```

## 设备互联

### 代理和互联并用

- 内置 tsnet 的控制、协商和中继连接使用普通 Windows 网络路径。不会给整个互联进程直连权限。代理切换后通过受限管道发起 routeRefresh，触发网络监测、重新绑定传输和路径探测，保留 tsnet 身份和 Orca 监听器。保护暂停时不发起新连接，仍允许本机停止操作。检测到保护进程意外退出时尝试结束内置子进程，无法保证瞬时阻断。
- MeshCore/proxy_test.go 以 SHA-256 校验随包 Xray，在回环地址运行两个固定目标入口和一个仅接受本机测试协调器、DERP 端口的 SOCKS 测试节点。测试控制端对三个 tsnet 实例设置 OnlyTCP443。检查中继路径、节点字节计数、Orca 双向重绑后的有效载荷、文件接收和原身份重连。没有管理员授权、真实路由接管或外部账户。独立构建 MeshCore 且缺少 Xray 时跳过此用例，完整构建必须通过。
- 已安装客户端可选。ProtectedMesh 在桌面端经签名校验的官方 CLI 获取同一账户设备，核验 Tailscale 的 Windows 接口 GUID、描述、地址及最佳路由。提升端在启动前复核网卡、每个目的地址的路由和转发状态。仅从 Xray 的全覆盖地址集合中单独处理已核验设备与下述私有 IPv4 段，保留 DNS 和全 IPv6 限制。额外动态阻止规则按原网卡索引、源地址、设备目标集和端口约束双向传输，不创建永久放行规则。网卡或路由变化不会向已有清单添加新设备，出口节点和额外子网路由不在支持范围内。进入 TUN 的原始 100.64.0.0/10 目标在普通 DNS 和用户规则之前阻止。

### 内置核心

- MeshCore 使用 [Tailscale tsnet v1.106.8](https://pkg.go.dev/tailscale.com@v1.106.8/tsnet) 和其本地 API。在 Windows 上由当前用户进程托管，使用用户态网络栈，不注册系统服务，不安装虚拟网卡或修改默认路由。不对外提供本机管理 HTTP 接口。需要整机级访问时，可显式选择已安装的客户端。
- MeshCore/build.ps1 校验 SDK 的固定 SHA-256，下载经 go.sum 校验的依赖并执行 go mod verify。prepare.ps1 从固定散列的官方模块存档生成工作副本。使用 Go overlay 停用官方系统右键菜单写入，并在上游 Taildrop 检查之前增加同一用户、临时接收窗口和大小限制。原模块缓存保持原样。更新依赖时请复核散列、差异、上游授权条件和测试结果。构建标签去掉日志上传、端口映射、子网广播、出口节点、SSH、Web 管理和自动更新等功能。依赖许可由 notices.ps1 汇总。
- 构建后，工作区中的 CakeNet.Link.exe 作为资源装入 CakeNet.exe。用户首次手动连接时，桌面程序再将内置副本写入当前账户的专用目录。在只读锁下逐字节核对 SHA-256，使用不继承身份密钥和额外控制地址的子进程环境。Job Object 绑定进程生命周期。请求经私有匿名管道传递，不将文件路径、身份令牌或授权 URL 放入子进程参数。
- 身份状态使用独立的 ipn.StateStore，由 Windows 用户级 DPAPI 加密后原子写入。读取失败时不会用空身份覆盖。官方浏览器登录只允许规范的 login.tailscale.com 授权路径，UI 只得到可登录标志。收件箱由上游 Taildrop 在用户专属本地目录暂存，文件内容不属于 DPAPI 身份库。
- 前端只传短期选择值。状态投影排除其他用户、共享、带标签、未知归属或不可用地址，移除密钥和登录链接。操作前重新检查账户和双方身份、地址、网络状态、文件传输权限。内置版通过本机 LocalClient 和稳定设备标识传文件。Native 文件选择和二次确认使用同一只读句柄。停止正在传输的文件可能会断开内置连接，已送达的数据不能撤回。
- 接收默认关闭。临时接收限 10 分钟，不跨连接保留。处理前核对同一用户，禁用重叠传入请求，限制每次传入文件体为 2 GiB。文件保存使用同目录临时文件，检查长度并附加 Internet Zone 标记后以不覆盖方式提交，不自动打开。
- 内置远程桌面使用临时本地回环端口。核对 mstsc 进程及连接归属后，再用内置 netstack 直达指定 Windows 对端的 3389。不会回退到系统网络。没有入站远程桌面服务。
- --embedded 在临时目录中检查选择和图标持久化、登录域名限制、收件箱安全保存、实际内置程序的离线握手、关闭和拒绝被修改的测试副本。MeshCore 的独立测试使用本机的 testcontrol、DERP、STUN 和三个 tsnet 实例，测试模拟登录、设备发现、加密互联、受控收件、固定目的端口和身份恢复。仅测试代码包含模拟协调服务器。

### Orca 项目互联

- 本功能由 CakeNet 的桌面程序和 MeshCore 承载。兼容性按 [Orca 1.4.316](https://github.com/stablyai/orca/tree/v1.4.316) 的 [Windows 客户端](https://github.com/stablyai/orca/blob/v1.4.316/src/shared/remote-runtime/requests/remote-runtime-request-websocket.ts)、[自定义地址](https://github.com/stablyai/orca/blob/v1.4.316/src/renderer/src/components/settings/runtime-environments/pairing/RuntimePairingGeneratorForm.tsx)、[本机转发确认](https://github.com/stablyai/orca/blob/v1.4.316/src/renderer/src/components/runtime-access/RuntimeHostAccessForm.tsx) 和 [已存连接更新](https://github.com/stablyai/orca/blob/v1.4.316/src/main/ipc/runtime-environments/pairing/runtime-environment-pairing-verification.ts) 检查。Orca 自行管理项目、授权和加密会话。CakeNet 不导入设备凭据、访问链接或项目配置。
- Windows 端只识别当前会话、默认用户安装目录或 Program Files 中的 Orca.exe。先验证端口归属、签名发布者、产品和公司信息，再由子进程核对启动时间、会话和映像名并持有进程句柄。签名检查使用本地信任缓存。Core 只允许同一进程拥有的客户端经 127.0.0.1:17668 访问已选 Mac 的 6768，使用内置 netstack，没有系统网络回退。
- 反向连接需用户单独勾选并在原生窗口确认，监听仅位于内置 tsnet 的专用 IPv4 地址。校验发送方地址、稳定 ID、当前账户、标签、在线状态及 WhoIs 结果。另需 Windows Orca 自己的网络分享已经启用。连接本机 127.0.0.1:6768 后再次核对已接受连接的进程。CakeNet 不改变主机的防火墙或 Orca 的监听范围。[Orca 生成网络分享](https://github.com/stablyai/orca/blob/v1.4.316/src/main/runtime/rpc/server/pairing/pairing-offer-requests.ts) 可能使其监听所有 IPv4 接口，撤销需在 Orca 内完成。
- 仅透传根路径 WebSocket 升级和其后字节，限制请求头长度、时间、会话数，拒绝 Origin、Cookie、代理请求或其他路径。握手应答必须对应当前请求。就绪标志和连接数不代表 Orca 已授予权限。身份每两秒检查一次，进程退出、身份失效、已开启的分享监听关闭或用户停止时关闭通道和活动连接。新进程需要重新选择，不持久化反向访问意愿。
- 测试命令 `dotnet run --project Checks -- --embedded` 使用合成状态验证双向权限投影和未登录拒绝。`--read-orca` 是可选的签名、进程和监听端口只读检查。可选 Go 用例 TestInstalledOrcaSocket 需为当前测试进程设置 CAKENET_TEST_ORCA_BIRTH（已确认的桌面进程 StartTime.ToFileTimeUtc()）。它不连接该端口。
- `.\MeshCore\build.ps1 -Test` 在隔离网络中运行实际 WebSocket 客户端和模拟 Orca 服务器，测试双向二进制传输、无反向授权、未分享、错误进程、端口冲突、第三台同账户设备、撤销、身份改变和资源释放。Debug 的 --capture 在两种窗口宽度下检查按钮、默认关闭、引导、掩码和模拟状态，禁止触发实际通道和剪贴板。

### 内网 SSH

- `SshProfile` 只接受单条 `ssh [选项] 用户名@主机`，解析受支持的选项 `-CAXY`，禁止附加命令和自定义选项。`SshProfiles` 以独立用途标记调用 [Windows 账户级 DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)，临时文件中也只有加密数据。浏览器只获得版本标识、选项、状态和掩码地址。已保存命令与当次内网访问授权分离。
- `SshLookup` 仅处理用户明确发起并确认的查询。通过 [DnsQuery_W](https://learn.microsoft.com/en-us/windows/win32/api/windns/nf-windns-dnsquery_w) 限定完整域名、禁用后缀搜索、多播和 NetBT，保护期间追加 [DNS_QUERY_NO_WIRE_QUERY](https://learn.microsoft.com/en-us/windows/win32/dns/dns-constants)。只接受原问题对应的 A 或 CNAME 链中的唯一私有 IPv4，拒绝附加区、混合结果、循环和合成地址。用户确认后固定该地址。连接时仍执行原有物理路径检查。
- `--ssh` 另测账号里的加号、命令注入拒绝、密文损坏、版本变化、无网络缓存查询、模拟 DNS 记录布局、仅在本次授权的 SSH 代理及 X11 转发选项。测试数据全部来自隔离目录，不读取真实 SSH 预设。

- Windows 原生确认后复核 Mac 稳定 ID、账户、地址和物理路径。`MeshCore/ssh.go` 只在内置 tsnet 自身 IPv4 的 2222 端口监听，使用设备身份、来源地址、在线状态与 WhoIs 验证连接。检查客户端和服务器的 [SSH 2.0 标识行](https://www.rfc-editor.org/rfc/rfc4253.html#section-4.2)，随后仅转发字节。未实现 SSH 服务、登录或密钥保管。版本标识检查不能替代主机密钥和用户认证。使用者可在远端执行的操作由服务器授权决定。
- `SshPipes` 使用当前用户专属的随机命名管道，双方核对进程 PID。授权与数据连接各用独立管道。`SshRoute` 限制单个 RFC 1918 字面地址、固定 TCP 22 和单一物理出口。先用 [IP_UNICAST_IF](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options) 固定接口，独占绑定源地址与临时端口，再提交申请。连接后重新检查，并在运行时定期复核。设备、地址、路由或保护状态异常会终止会话。每次最长 8 小时、最多 6 条并发连接。
- Xray 继续限制 DNS、IPv6、私有地址的 UDP、ICMP 和除 22 外的常规 TCP 端口。保护进程从启动时即在 ALE 连接及接收层阻止物理网络上的私有非 UDP 通信，补齐 TCP 22、端口 0 和其他协议。只有已就绪的保护会话可接收桌面端在受验证管道发来的目标、源地址、接口及端口集合，不接受程序路径、任意 WFP 条件或网段。
- 提升端复核上行接口和网关，按[过滤权重](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-weight-assignment)在本子层使用特定于映像、接口和五元组的 ALE 软许可及接口和五元组对应的出站传输层软许可。无入站放行。使用事务更换规则，释放本机端口前请求撤销。正常心跳不重建过滤器，失效 15 秒后在下一次守护检查中收回，迟到的续期不能恢复授权。撤销失败进入阻断状态。
- Go 测试用一次性身份和仅回应测试消息的 SSH 服务器。跨进程测试在本机模拟协调服务、设备和服务器，保留真实 tsnet、双向 PID 验证、命名管道及 SSH 握手，用回环网卡、临时端口代替真实内网路径。另测代理路径切换、Orca 并用、错误设备、协议拒绝和断开。测试程序不会放入便携包。

### 已安装客户端与兼容性

- 程序使用 CakeNet 名称，项目命名空间和单实例互斥锁保留 FlowRoute 以兼容升级。新安装使用 %LOCALAPPDATA%\CakeNet，原有数据继续使用旧目录。interface.json 仅保存图标与设备模式。原来的加密库和规则不参与外观变更。
- 仅调用标准目录内经 [WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust) 核验的官方程序。使用本机证书缓存验证签名、实际发布者和原始文件名，不做在线吊销查询。仅允许固定的 [Tailscale CLI](https://tailscale.com/docs/reference/tailscale-cli) 功能。若实际系统路由、适配器说明或设备身份不符，停止对端操作。
- 官方客户端沿用原有身份和网络配置，其断开操作影响整个已安装客户端。客户端切换只保存选择，内置版运行时先断开才能切换。已安装版可先连接再开启全机代理。未验证的设备路径不开放，不能在代理运行时新启用系统级 Tailscale。内置版支持两种开启顺序。

## 实机验收边界

自动验证不能代替管理员权限下的 Windows 联网测试。请在可回滚且获准的 Windows 环境核对以下场景。

1. 取消 UAC、其他代理已启动或保护条件不满足时，验证首页状态与系统网络一致。
2. 使用「全部代理」分别在仅 IPv4 和双栈 Wi-Fi 上开启连接，验证物理接口只能观察到预期节点连接、首跳准备流量及必要链路控制通信。检查系统和浏览器的 DNS、IPv6、WebRTC，核对网站展示的出口。
3. 在受控环境模拟节点停机、网络切换、代理内核退出，确认没有自动改走默认网络，内置检测窗口关闭。明确区分内核与独立保护进程的生命周期。
4. 主动关闭及正常退出后核对专用网卡、路由、DNS 与临时过滤规则是否撤销，第三方软件设置是否保持不变。系统重启或保护进程意外终止时，不能依赖动态规则持续阻断。
5. 分别先启动内置互联、先启动代理，检查 Mac 方向双向 Orca、代理出口及底层网卡流量。再用已安装版的已核验设备检查内外层流量，确认设备地址不会通过错误网卡或代理出站。测试失去网卡、路由变化和设备清单变化时的处理。
6. 选择「按需代理」，在同一浏览器核对选中与未选中的域名，另检查 Orca 和普通应用的出口。验证关闭独立 DNS、开启加密主机名、缓存地址、网段冲突、切换物理接口和代理失败时的行为。允许直连的站点会看到本地公网 IP。
7. 在获准的两台测试设备间分别核对直连和中继、地址变化、账户切换、策略限制以及外部 VPN 接管路由时的提示。用不含个人信息的测试文件核对确认、取消、接收和中途断开。操作系统远程桌面登录、Taildrop 接收和真实互联网络切换需单独实测。
8. 在获准的独立实验网络中，用已知指纹的测试服务器和 Mac 验证内网 SSH。覆盖关闭代理、全部代理、按需代理及两种开启顺序。检查物理网卡只出现授权服务器的指定 TCP 22 连接，普通应用无新增直连权限。确认未选设备无法连接、Orca 互不干扰，并测手动撤销、网络变化和保护异常。
