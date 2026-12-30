# CakeNet 的数据与联网说明

本说明适用于 Windows 预览版 v0.11.0-preview.2。使用第三方服务时，服务商仍按各自的政策处理请求。请在你有权使用的网络和设备上操作。

## 本机保存什么

首次安装使用 `%LOCALAPPDATA%\CakeNet`。从流向升级的用户可能继续使用 `%LOCALAPPDATA%\FlowRoute`。应用目录与个人资料目录分开。请勿把整个个人资料目录作为故障附件。

| 内容 | 处理方式 |
| --- | --- |
| 节点、分组、代理链与订阅 | 当前 Windows 账户下用 [DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) 保护的节点库。v2rayN 数据库仅在用户选择导入时以只读方式打开。 |
| 规则、偏好、备份 | 可读的本地文件，可能包含程序路径、域名和 IP。用户选择的应用和本机网卡状态用于显示和检查。 |
| 内置 Tailscale | 独立登录资料，设备状态使用当前账户保护。接收的文件内容以原样暂存在收件箱，需自行保存。 |
| 内网 SSH | 手动临时连接仅供本次使用。「保存命令」将登录名、主机、受支持的 SSH 选项及后来确认的地址用当前 Windows 账户的 DPAPI 加密保存到 `ssh-profile.dpapi`。不保存密码、私钥、Mac 授权或转发许可。诊断摘要不含这些内容。复制的命令会包含账号和地址。应用[请求 Windows 排除剪贴板历史和云同步](https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard-formats#cloud-clipboard-and-clipboard-history-formats)。其他应用、远程桌面、终端历史仍可能留下副本。 |
| 界面与剪贴板 | WebView2 在本地使用浏览器资料。复制分享链接会将凭据写入系统剪贴板。即使程序尝试清除，剪贴板历史、同步工具和其他软件也可能保留内容。 |

同一账户里的其他程序可能读取你的数据。页面遮挡、账户加密和 InPrivate 检测窗口都有各自的边界。敏感操作前请停止屏幕共享。即使隐藏地址，节点别名、设备名和订阅服务商仍可能泄露身份。

## 什么时候联网

| 操作 | 可见信息与接收方 |
| --- | --- |
| 打开程序或分流页面 | 读取本机资料和网络状态。没有 CakeNet 账号、分析上报或在线规则下载。已启用且到期的订阅可能更新。系统组件仍按 Windows 自身设置运行。 |
| 保存或更新订阅 | 默认手动更新。请求时，选定的提供商会接收到 URL 中的凭据、请求标识和连接来源。可在每个订阅中关闭定时更新。 |
| 测试节点 | 通过所测节点向 www.microsoft.com 发出 HTTPS HEAD 请求。每个节点会产生连接和少量流量。延迟排名只在本次运行中保留。 |
| 开启代理 | 首跳为域名时，连接前向 Cloudflare 加密查询该地址。连接后，普通 DNS 查询由内核接管，按需代理可先分配临时地址。真实地址查询通过节点发往加密解析服务，并定期查询 example.com 检查连接。自带解析服务的应用可能走自己的出口。 |
| 浏览网页 | 直连网站可见本机公网 IP，走代理的网站通常可见代理出口。节点提供商可见连接来源和部分目的信息。不同资源可以走不同路径。 |
| IP 纯净度 | 只在主动打开检测时访问第三方网站及其资源。对方能看到当前出口、浏览器信息和检测结果。应用不会收集评分。 |
| 设备互联 | 登录、协调、设备发现、直连和必要的中继涉及 Tailscale 服务。对方可以看到设备身份、连接状态和主动发送的内容。Orca 项目访问由 Orca 授权。 |
| 获取内网地址 | 保存命令、启动或刷新时不会解析服务器域名。主动点「获取内网地址」并确认后，未开启代理时通过 Windows DNS 查询域名，不发送用户名。代理开启时只检查本机 DNS 缓存。不会自动切换到备用解析服务。 |
| 内网 SSH | 指定 Mac 通过内置互联的 TCP 2222 发起 SSH 连接。Windows 经已核验的物理网络直连授权服务器 TCP 22，代理开启时也如此。服务器和网络管理员可观察来源、目标、时间和流量。CakeNet 检查双方 SSH 版本标识，登录及主机密钥验证由 Mac 与目标服务器完成。勾选转发后，远端可能借用 SSH 身份或访问 X11 会话。 |
| 本机自检 | 读取当前状态并在本地显示摘要。点「复制摘要」才写入剪贴板。不会自动上传，也不附带网络地址、真实路径或凭据。 |

## 撤销与删除

先保存收到的文件，在「内网 SSH」或托盘停止临时连接。如需删除预设，在内网 SSH 的「管理」中点「删除命令」。在 Orca 中撤销不再需要的配对，退出内置互联账号，按需要在 Tailscale 移除设备。关闭代理并从托盘退出后，可以删除程序文件。删除程序不等于清除本机资料。仅在确认不再需要资料和备份时，才自行移除对应账户目录。已发送的文件、第三方记录、系统历史和远端授权不会因本机删除而消失。

## English summary

Node and subscription data are stored per Windows account. Rules, preferences, file-transfer contents and clipboard history can contain sensitive information. CakeNet does not send an analytics report. Subscription updates, latency checks, proxy DNS and health checks, test sites and optional Tailscale connections contact third parties. Direct connections expose your local public IP. The optional SSH connection to the confirmed server uses the Windows physical network even during proxy use. An optional SSH preset is encrypted per Windows account. A user-requested lookup uses Windows DNS or only its local cache while the proxy is on. The copied command contains addresses and the supplied login name or alias. Review any support text before sharing it.
