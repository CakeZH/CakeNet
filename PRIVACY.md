# CakeNet 的数据与联网说明

本说明适用于 Windows 和 Mac 预览版 v0.15.0-preview.1。第三方服务按各自政策处理请求。请在有权使用的网络和设备上操作。

## 本机保存什么

Windows 首次安装使用 `%LOCALAPPDATA%\CakeNet`。从流向升级的用户可能继续使用 `%LOCALAPPDATA%\FlowRoute`。应用目录与个人资料目录分开。请勿把整个个人资料目录作为故障附件。

| 内容 | 处理方式 |
| --- | --- |
| 节点、分组、代理链与订阅 | Windows 用当前账户的 [DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) 保护本机节点库。Mac 用登录钥匙串中的独立随机密钥，以 AES-256-GCM 加密保存在 `~/Library/Application Support/CakeNet/library.mac.v1`。两端互不自动同步。导入 v2rayN 时只读打开用户选定的数据库。 |
| 规则、偏好、备份 | Windows 为可读的本地文件，可能包含程序路径、域名和 IP。Mac 规则与偏好随节点库加密保存。应用与网卡信息用于显示及检查。 |
| 配对身份 | Windows 通过当前账户 DPAPI 保护 DirectPair/direct.v1，Mac 使用登录钥匙串的 CakeNet Direct 项。保存本机私钥、身份证书、对端公钥证书和直连地址。选择中继时另存 zrok 账号令牌和待清理的临时环境 ID。Mac 的应用支持目录含本地运行锁和唤醒套接字。 |
| 内网页面 | 站点授权、地址和临时网页入口按会话管理，不写入配对记录。独立浏览器窗口会使用临时目录。浏览器及系统可能保留缓存、崩溃文件、访问记录或站点名。CakeNet 不读取日常浏览器的登录状态。 |
| 内网 SSH | 手动临时连接仅供本次使用。「保存命令」将登录名、主机、受支持的 SSH 选项及后来确认的地址用当前 Windows 账户的 DPAPI 加密保存到 `ssh-profile.dpapi`。不保存密码、私钥、Mac 授权或转发许可。诊断摘要不含这些内容。复制的命令会包含账号和地址。应用[请求 Windows 排除剪贴板历史和云同步](https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard-formats#cloud-clipboard-and-clipboard-history-formats)。其他应用、远程桌面、终端历史仍可能留下副本。 |
| 界面与剪贴板 | Windows 使用本地 WebView2，Mac 控制页运行在默认浏览器，能接触用户在页面中输入的分享链接和订阅凭据。请使用可信浏览器，留意扩展、同步和屏幕录制。复制链接会将凭据写入系统剪贴板。剪贴板历史、同步工具和其他软件可能保留副本。 |

同一账户里的其他程序可能读取你的数据。页面遮挡、账户加密和 InPrivate 检测窗口都有各自的边界。敏感操作前请停止屏幕共享。即使隐藏地址，节点别名、设备名和订阅服务商仍可能泄露身份。

## 什么时候联网

| 操作 | 可见信息与接收方 |
| --- | --- |
| 打开程序或分流页面 | 读取本机资料和网络状态。没有 CakeNet 账号、分析上报或在线规则下载。已启用且到期的订阅可能更新。系统组件仍按操作系统设置运行。 |
| 保存或更新订阅 | 仅保存资料不会联网。勾选立即更新、主动更新或开启定时更新后，提供商会收到网址中的凭据、请求标识和连接来源。Mac 在代理关闭时按设置直接访问或经过选定节点。直接连接和测试首跳域名时可能使用本机 DNS。 |
| 测试节点 | 通过所测节点向 www.microsoft.com 发出 HTTPS HEAD 请求。每个节点会产生连接和少量流量。延迟排名只在本次运行中保留。 |
| 开启代理 | 首跳为域名时，连接前向 Cloudflare 加密查询该地址。连接后，普通 DNS 查询由内核接管，按需代理可先分配临时地址。真实地址查询通过节点发往加密解析服务，并定期查询 example.com 检查连接。自带解析服务的应用可能走自己的出口。 |
| DNS 缓存 | Windows 按需代理可用 example.net 预热解析连接，全部代理不预热且关闭缓存。Mac 两种范围均仅在内核进程内缓存有效答案。两端的 example.com 连通性检查不使用缓存。退出内核后缓存释放。 |
| 浏览网页 | 直连网站可见本机公网 IP，走代理的网站通常可见代理出口。节点提供商可见连接来源和部分目的信息。不同资源可以走不同路径。 |
| IP 纯净度 | 只在主动打开检测时访问第三方网站及其资源。对方能看到当前出口、浏览器信息和检测结果。应用不会收集评分。 |
| 设备互联 | 仅连接配对的设备。Windows 主动连接 Mac 的指定 IPv4 地址和 TCP 48531 端口。两端核对证书。默认不开启中继。对端可见设备身份、地址、共享站点根地址与已开放的服务。启用按需代理的「设备直连」时，直连路径和确认过的本地服务使用物理网络。 |
| 可选 zrok 中继 | 开启并尝试连接时，直连未成功会向 api-v2.zrok.io 发送账号令牌，按需读取账号内的环境概览、创建临时环境和私有通道。zrok 及其 OpenZiti 网络可见连接地址、账号、设备类型、由配对证书指纹生成的稳定标签、时间与流量大小。设备间的应用数据仍经双向 TLS 保护。恢复直连后原有流可能继续经中继传输。正常退出会请求清理，异常中断时请检查控制台。仅在可信电脑上配置同一个账号。 |
| 从 Windows 发送节点与订阅 | 仅由 Windows 用户主动发起。已配对的 Mac 会先收到节点、分组和订阅数量及包大小。接收端在两分钟内确认后，Windows 才通过双向认证的连接发送整份节点库的受支持字段，包括节点凭据、完整订阅网址、User-Agent、分组、代理链、收藏与别名。若使用中继，密文会经过第三方网络。节点库不会通过剪贴板或发布仓库传送。Mac 在本机校验并用自己的密钥加密保存，回复合并计数。新订阅默认手动更新。两台设备上的程序在处理时可以接触明文，需信任双方设备。 |
| Mac 控制页 | 只监听本机回环地址。一次性凭据通过浏览器启动链接的片段传递，页面载入后清除片段。浏览器会话存储保留临时令牌和当前页面。重新打开应用会使旧控制页失效。不要分享链接、屏幕截图或浏览器调试数据。 |
| 互访网站 | 共享端核对网站的私有地址。按域名查询时只向本侧选定的内网 DNS 发送这个域名，管理员可能看到请求。站点可见共享端网络地址及登录数据。HTTPS 保留原站证书验证。HTTP 在共享端与网站之间是明文。临时回环入口会检查浏览器进程归属。已控制浏览器或拥有系统高权限的软件仍可能读取内容。 |
| Orca | 读取官方桌面应用的进程与本地监听状态。仅在用户启用后接入本机的 Orca WebSocket。项目、终端操作、账号与授权由 Orca 管理，关闭 CakeNet 不会撤销已有 Orca 配对。 |
| 获取内网地址 | 保存命令、启动或刷新时不会解析服务器域名。主动点「获取内网地址」并确认后，未开启代理时通过 Windows DNS 查询域名，不发送用户名。启用按需代理和设备直连时首次获取先查本机缓存。没有可用结果或主动重新获取时，确认后仅将这个域名通过明文 TCP 发给弹窗中的内网 DNS。仅在传输失败时尝试第二台已确认的内网 DNS，不回退至公共服务。内网 DNS 和网络管理员可以看到域名，内网 DNS 可能转发查询。 |
| 连接 Mac | Windows 系统 OpenSSH 经已确认的互联连接 Mac 登录服务。账户名等进程参数可能被本机其他软件读取。密码和密钥不通过 CakeNet 表单输入。 |
| 内网 SSH | 指定 Mac 的系统 SSH 通过本机 127.0.0.1 的 TCP 2222 入口发起 SSH 连接。Windows 经已核验的物理网络直连授权服务器 TCP 22。服务器和网络管理员可观察来源、目标、时间和流量。CakeNet 检查双方 SSH 版本标识，登录及主机密钥验证由 Mac 与目标服务器完成。勾选转发后，远端可能借用 SSH 身份或访问 X11 会话。 |
| 本机自检 | 读取当前状态并在本地显示摘要，不会自动上传。Mac 还会校验内置组件并用空白测试配置离线运行内核。 |

## 撤销与删除

解除配对或删除 Windows 节点不会删除 Mac 已接收的记录。请在需要清理的设备上分别移除节点和订阅。若凭据误发，请向服务商更换订阅地址及节点认证信息。

在共享端停止网站、SSH 和 Orca，并在两端解除配对。如需删除 SSH 预设，在「内网 SSH」管理中删除命令。解除配对后本机仍保留自己的设备证书。确认不再需要资料后，可在完全退出程序并备份所需数据后，分别清理 Windows 当前账户的 DirectPair 目录和 Mac 登录钥匙串的 CakeNet Direct 项。不要删除其他应用的数据。删除应用不等于撤销网站、Orca、SSH、旧版设备登录或第三方记录。

Mac 节点库与配对分开。确认不再需要数据并退出应用后，可单独清理 `library.mac.v1` 和登录钥匙串 CakeNet 下的 `mac-library-key.v1`。删除密钥会使原库无法恢复。升级或回退时请保留这些项目。程序不会更改第三方系统代理的持久设置。

## English summary

Windows protects node credentials with DPAPI. macOS stores the encrypted catalog locally using a random key in the login keychain. Pairing credentials use separate storage. Device connections use no relay. Subscription refreshes contact the provider. Latency tests access Microsoft through each node. The proxy uses Cloudflare DNS and checks example.com. Local intranet lookups disclose the approved hostname to the selected resolver. Removing the app leaves per-user data in place.
