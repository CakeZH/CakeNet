<p align="center"><img src="FlowRoute/UI/Ink.svg" alt="" width="72"></p>

<h1 align="center">CakeNet</h1>

<p align="center">用同一个浏览器，让选定的网站走代理，让其他网页走本地。</p>
<p align="center"><b>Windows x64</b>　·　中文界面　·　公开预览版　·　源码可见</p>
<p align="center"><a href="https://github.com/CakeZH/CakeNet/releases/tag/v0.10.0-preview.1"><b>下载已发布的 v0.10</b></a>　·　<a href="docs/GUIDE.md">使用手册</a>　·　<a href="PRIVACY.md">数据与联网</a>　·　<a href="docs/ENGLISH.md">English</a></p>

![CakeNet 分流规则，两列开关分别选择应用和网站](docs/images/rules.png)

CakeNet 把节点管理、分流和两台电脑间的设备互联放在一个 Windows 应用里。可以直接导入已有配置，也可以只开设备互联。**程序不提供代理服务器、免费节点、订阅或共享账号。** 截图使用演示数据。

> **版本提示**　[已发布的 v0.10](https://github.com/CakeZH/CakeNet/releases/tag/v0.10.0-preview.1) 不含内网 SSH。这里的 v0.11.0-preview.2 源码可按[构建说明](BUILD.md)生成带此功能的 Windows 便携包。

## 第一次使用

1. 从 [v0.10.0-preview.1 发布页](https://github.com/CakeZH/CakeNet/releases/tag/v0.10.0-preview.1) 下载 `CakeNet-0.10.0-preview.1-win-x64.zip` 和 `SHA256SUMS.txt`。GitHub 自动生成的 Source code 压缩包仅供开发者使用。
2. 核对校验值，解压整个 ZIP，再以普通用户打开 `CakeNet.exe`。需要 Windows 10 / 11 x64 和 [Edge WebView2 运行时](https://developer.microsoft.com/microsoft-edge/webview2/)。所需 .NET 运行时、Xray 和应用内 Tailscale 核心已随包提供。
3. 按下面的表格选择用途。打开程序时代理默认关闭。首次使用代理时需要同意 Windows 管理员提示，单独使用内置互联不需要开启代理。

| 我想做什么 | 在哪里设置 |
| --- | --- |
| 已经在用 v2rayN | 首页 → 从 v2rayN 导入。只读导入本机支持的节点与分组，开启代理前先退出原客户端。 |
| 有订阅或分享链接 | 首页 → 订阅地址或分享链接。首次保存订阅后点「更新」，在「节点」里点「选用」。 |
| 只代理几个网站 | 分流规则 → 按需代理。勾选网站即可，给整个浏览器添加规则会影响它打开的所有网页。 |
| 只连接另一台电脑 | 设备互联 → 开始连接。两端使用同一 Tailscale 账户。Orca 项目访问还需在 Orca 中单独授权。 |
| 在 Mac 登录内网服务器（0.11） | 设备互联 → 内置 Tailscale → 内网 SSH。选择一台 Mac 和一台已获准的 SSH 服务器。 |
| 网络异常，想恢复 | 先暂停敏感连接，在主界面或托盘点「关闭代理」。偏好设置 → 本机自检可查看不含地址和凭据的摘要。 |

<details>
<summary>用 PowerShell 核对下载文件</summary>

在下载目录运行下方命令，将结果与发布页上的 `SHA256SUMS.txt` 中同名文件的值逐字比对。如果不一致，请勿运行。校验值用于核对文件完整性，不能代替签名。

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '.\CakeNet-0.10.0-preview.1-win-x64.zip'
```

预览版尚未进行代码签名。遇到系统警告，请先核实来源。无需关闭 SmartScreen、防病毒软件或 Windows 防火墙。
</details>

## 选择代理范围

**全部代理** 是新安装的默认范围。开启后，应用将通常的 IPv4 公网连接送往所选节点。**按需代理** 首次推荐 Orca 与内置 AI、Google、ChatGPT 和 YouTube。普通应用默认走本地。GitHub、开发依赖、编辑器和脚本工具可分别开启。

打开「试试规则」，输入 `example.org`，再加上 `Orca.exe`，可以看到同一个目标如何因应用而改变出口。预览不会访问网站。

| 空白首页 | 本地规则预览 |
| --- | --- |
| ![首次使用页面](docs/images/welcome.png) | ![本机匹配结果](docs/images/preview.png) |

## 用 Mac 登录内网服务器

可以先在「内网 SSH → 保存命令」粘贴一条登录命令。命令会加密保存到当前 Windows 账户。用域名登录时，连上可信内网再点「获取内网地址」。地址确认后，开启代理也能复用。SSH 代理和 X11 转发默认关闭。

也可以直接选择 Mac，填写服务器的内网 IPv4。若平时在 Mac 使用 `ssh lab-server`，选择「已有 SSH 别名」并填写 `lab-server`。核对后复制命令，在指定 Mac 上运行，首次连接先核对服务器指纹。Windows 无需开启远程登录。

只在内置 Tailscale 地址上接收该 Mac 的 TCP 2222 连接。即使开启全部代理，目标服务器的 TCP 22 仍通过这台 Windows 的物理网络连接。默认关闭，最长 8 小时，随时可从托盘停止。仅在得到授权的网络上使用。[查看条件与限制](docs/GUIDE.md#用-mac-登录内网-ssh-服务器)

<details>
<summary>查看内网 SSH 设置示例</summary>

![命令已保存，等待进入内网后再获取地址](docs/images/ssh-pending.png)

![演示设备、服务器地址及 Mac 上已有 SSH 别名](docs/images/ssh.png)
</details>

## 使用前请了解

- **本地直连会暴露本地公网 IP。** 自带加密解析、隐藏主机名、复用连接和应用代联网可能影响网站识别。需要统一出口时选「全部代理」。请勿把代理、IP 评分或临时断线保护当作匿名保证。
- 代理通过 TUN 和临时 Windows 过滤规则工作，限制本机 IPv6 外联。部分局域网、公司 VPN 和仅支持 IPv6 的服务可能不可用。请遵守所在网络的使用规定，避免在唯一的远程会话中切换网络。
- 设备互联使用 Tailscale 登录及协调服务。内置模式只承载应用提供的功能，不会把两个局域网桥接起来。Mac 端需另备可用的 Tailscale。互访 Orca 项目时还需安装并配对 Orca。完整限制见[设备互联说明](docs/GUIDE.md#两台电脑互联)。
- 关闭窗口可能只会最小化到托盘。升级前请保存工作，从托盘「退出」旧版后再打开新版。解压到新目录仍会读取同一 Windows 账户的数据。
- 已做本机回环、模拟设备和界面测试。尚未在各种真实网卡、管理员隧道和公司 VPN 组合上完成实机验收。请先在能本地恢复网络的设备上试用。

## 反馈与开发

[报告普通问题](https://github.com/CakeZH/CakeNet/issues/new/choose) · [私下报告安全问题](SECURITY.md) · [构建与验证](BUILD.md) · [参与贡献](CONTRIBUTING.md) · [版本说明](CHANGELOG.md)

请勿发布节点链接、订阅、登录码、配对链接、真实 IP、个人目录或未遮挡的截图。可以先查看「偏好设置 → 本机自检」，确认内容后只复制摘要。

## 许可

CakeNet 自有部分采用 [MIT + NO CLAUDE，MITNC-1.0](LICENSE)。该许可明确排除 Anthropic, PBC 及条款列出的其他主体。独立第三方用户使用自己选择的工具时须遵守第 2(c) 条。此项目公开源码，但不符合 [OSI 开源定义](https://opensource.org/osd)的非歧视要求。

第三方组件、数据和图标继续适用各自的[原始许可和声明](Licenses/README.md)。CakeNet 是独立项目，未获相关服务商背书。
