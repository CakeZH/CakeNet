<p align="center"><img src="FlowRoute/UI/Ink.svg" alt="" width="72"></p>

<h1 align="center">CakeNet</h1>

<p align="center">按应用和网站分流，让自己的两台电脑互访获准的内网页面。</p>
<p align="center"><b>Windows x64 与 macOS</b>　·　中文界面　·　开发预览版　·　源码可见</p>
<p align="center"><a href="https://github.com/CakeZH/CakeNet/releases/download/v0.12.0-preview.1/CakeNet-0.12.0-preview.1-macOS-universal.zip"><b>下载 Mac 通用版</b></a>　·　<a href="https://github.com/CakeZH/CakeNet/releases/download/v0.12.0-preview.1/CakeNet-0.12.0-preview.1-win-x64.zip"><b>下载 Windows x64</b></a>　·　<a href="https://github.com/CakeZH/CakeNet/releases/tag/v0.12.0-preview.1">预览版说明与校验值</a></p>
<p align="center"><a href="docs/MACOS.md">Mac 安装</a>　·　<a href="docs/GUIDE.md">Windows 手册</a>　·　<a href="docs/DIRECT.md">两台电脑配对</a>　·　<a href="PRIVACY.md">数据与联网</a>　·　<a href="docs/ENGLISH.md">English</a></p>

![CakeNet 分流规则，两列开关分别选择应用和网站](docs/images/rules.png)

CakeNet 在 Windows 上提供节点管理和分流。Mac 端负责与 Windows 直接互联。可以直接导入已有配置，也可以只开设备互联。**程序不提供代理服务器、免费节点、订阅或共享账号。** 截图使用演示数据。

> **v0.12.0-preview.1** 是直连预览版。两端都要使用新版，不依赖 Tailscale。旧版设备配对不会迁移。Mac 版适用于 macOS 13 及以上，尚未经过 Apple Developer ID 签名、公证或真机验收。请保留现有工作连接，确认新版可用后再切换。[旧版下载](https://github.com/CakeZH/CakeNet/releases/tag/v0.10.0-preview.1) · [构建说明](BUILD.md)

## 第一次使用

1. 使用同一版本的两端程序。核对来源和配套的 SHA256SUMS.txt，解压完整的 ZIP。请保留仍在使用的旧版。
2. Windows 10 / 11 x64 上以普通用户打开 CakeNet.exe，需要 [Edge WebView2 运行时](https://developer.microsoft.com/microsoft-edge/webview2/)。.NET 运行时、Xray 和互联组件已包含在内。Mac 只用作设备互联时不需要代理节点。
3. 按下面的表格选择用途。打开程序时代理默认关闭。首次使用代理时需要同意 Windows 管理员提示，单独使用内置互联不需要开启代理。

| 我想做什么 | 在哪里设置 |
| --- | --- |
| 已经在用 v2rayN | 首页 → 从 v2rayN 导入。只读导入本机支持的节点与分组，开启代理前先退出原客户端。 |
| 有订阅或分享链接 | 首页 → 订阅地址或分享链接。首次保存订阅后点「更新」，在「节点」里点「选用」。 |
| 只代理几个网站 | 分流规则 → 按需代理。勾选网站即可，给整个浏览器添加规则会影响它打开的所有网页。 |
| 在任一端登录对方的内网站点 | 设备互联 → 开始配对。核对两台设备的指纹，连接后由网站所在的一侧点「添加网站」。 |
| 用 Orca 互相操作项目 | 两端分别启用 Orca 互联，在 Orca 内配对并控制项目权限。 |
| 两端使用终端 | 各自单独确认内网 SSH 或 Mac 远程登录，操作见[直连手册](docs/DIRECT.md)。 |
| 网络异常，想恢复 | 先暂停敏感连接，在主界面或托盘点「关闭代理」。偏好设置 → 本机自检可查看不含地址和凭据的摘要。 |

<details>
<summary>用 PowerShell 核对下载文件</summary>

在软件包目录运行下方命令，将结果与可信来源提供的 `SHA256SUMS.txt` 中同名文件的值逐字比对。如果不一致，请勿运行。校验值用于核对文件完整性，不能代替签名。

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '.\CakeNet-0.12.0-preview.1-win-x64.zip'
```

预览版尚未进行代码签名。遇到系统警告，请先核实来源。无需关闭 SmartScreen、防病毒软件或 Windows 防火墙。
</details>

## 选择代理范围

**全部代理** 是新安装的默认范围。开启后，应用将通常的 IPv4 公网连接送往所选节点。**按需代理** 首次推荐 Orca 与内置 AI、Google、ChatGPT 和 YouTube。普通应用默认走本地。GitHub、开发依赖、编辑器和脚本工具可分别开启。

打开「试试规则」，输入 `example.org`，再加上 `Orca.exe`，可以看到同一个目标如何因应用而改变出口。预览不会访问网站。

| 空白首页 | 本地规则预览 |
| --- | --- |
| ![首次使用页面](docs/images/welcome.png) | ![本机匹配结果](docs/images/preview.png) |

## Windows 与 Mac 直连

![在 Windows 管理已配对的 Mac 和双向网站共享](docs/images/link-local.png)

<details>
<summary>查看 Mac 端的设备互联控制页</summary>

![Mac 端查看 Windows 共享的网站，也可以添加本机内网站点](docs/images/mac-direct.png)

控制页截图来自本地浏览器测试，使用模拟设备。Mac 的菜单栏、钥匙串和本地网络权限仍待真机验证。
</details>

1. 两台电脑交换公钥配对码，核对指纹。Windows 需要能到达 Mac 的 TCP 48531。受限网络可能无法连接。没有中继或自动端口映射。
2. 由能正常访问内网的一侧添加获准的网站。另一侧点「打开网页」并在独立窗口用自己的账号登录。可以双向同时使用。每次只允许指定协议、主机和端口下的所有路径，最长 8 小时。
3. Windows 使用代理时，只有「按需代理」并开启「设备直连」才允许互联。「全部代理」暂停互联。Mac 的系统代理保持不变。

详见[配对和网页授权](docs/DIRECT.md)及 [Mac 预览说明](docs/MACOS.md)。本次迁移不包含旧版的文件收发与远程桌面入口。

## 使用前请了解

- **本地直连会暴露本地公网 IP。** 自带加密解析、隐藏主机名、复用连接和应用代联网可能影响网站识别。需要统一出口时选「全部代理」。请勿把代理、IP 评分或临时断线保护当作匿名保证。
- 代理通过 TUN 和临时 Windows 过滤规则工作，限制本机 IPv6 外联。部分局域网、公司 VPN 和仅支持 IPv6 的服务可能不可用。请遵守所在网络的使用规定，避免在唯一的远程会话中切换网络。
- 授权网页的原始登录状态留在本机。跨域单点登录或外部资源可能被拦截。仅在两端、网站和网络都允许的情况下使用。Orca 和 SSH 各自单独授权。
- 关闭窗口可能只会最小化到托盘。升级前请保存工作，从托盘「退出」旧版后再打开新版。解压到新目录仍会读取同一 Windows 账户的数据。
- 已做本机回环、模拟设备和界面测试。尚未在各种真实网卡、管理员隧道和公司 VPN 组合上完成实机验收。请先在能本地恢复网络的设备上试用。

## 反馈与开发

[报告普通问题](https://github.com/CakeZH/CakeNet/issues/new/choose) · [私下报告安全问题](SECURITY.md) · [构建与验证](BUILD.md) · [参与贡献](CONTRIBUTING.md) · [版本说明](CHANGELOG.md)

请勿发布节点链接、订阅、登录码、配对链接、真实 IP、个人目录或未遮挡的截图。可以先查看「偏好设置 → 本机自检」，确认内容后只复制摘要。

## 许可

CakeNet 自有部分采用 [MIT + NO CLAUDE，MITNC-1.0](LICENSE)。该许可明确排除 Anthropic, PBC 及条款列出的其他主体。独立第三方用户使用自己选择的工具时须遵守第 2(c) 条。此项目公开源码，但不符合 [OSI 开源定义](https://opensource.org/osd)的非歧视要求。

第三方组件、数据和图标继续适用各自的[原始许可和声明](Licenses/README.md)。CakeNet 是独立项目，未获相关服务商背书。
