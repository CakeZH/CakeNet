# 安全问题与反馈

本说明适用于 v0.15.0-preview.1 的 Windows 和 Mac 开发预览版。在获准且可恢复网络的设备上复现问题。请区分[已发布版本](https://github.com/CakeZH/CakeNet/releases)与本地构建。

**可能涉及漏洞、凭据泄露、权限或错误外联时，请使用 [GitHub 私密安全报告](https://github.com/CakeZH/CakeNet/security/advisories/new)。** 如果该入口暂不可用，请在普通 Issue 中只请求私下联络，切勿公开细节。

可以提供版本、预期行为、实际行为、是否使用按需代理和必要的模拟配置。使用 `example.org`、`.invalid` 或示例数据代替真实服务。不要提交真实节点、订阅链接、密钥、设备登录码、配对链接、收件文件、数据库、原始日志或整个配置目录。

普通界面问题请使用 [Issues](https://github.com/CakeZH/CakeNet/issues/new/choose)。可先在「偏好设置 → 本机自检」确认摘要内容。程序不会自动发起报告。

## 使用边界

- 发布包未经开发者签名或 Apple 公证。请核对来源和散列值，保留系统安全检查。仅在主动开启代理时批准预期的管理员请求。管理员凭据只输入操作系统对话框。
- 使用单一远程会话时不要切换 VPN 或停止唯一的互联通道。使用公司设备前请先确认组织政策。
- 设备间默认仅直连。可选 zrok 中继只允许同一账号的私有通道，仍验证已配对证书。令牌可管理账号，请勿写入日志、截图、问题报告或共享给他人。请分别核对两台设备的指纹，不要转发浏览器控制页链接。Mac 直连只在用户选择的地址监听。即使服务尚未共享，直连的对端也可能看到你的地址。
- 「发送到 Mac」会传送 Windows 节点库的凭据和完整订阅网址。请核对两端指纹，确认每个分组都允许交给这台 Mac。收到意外请求时选择拒绝。该功能无需额外管理员授权，不要求粘贴密钥。接收方合并后独立持有副本，撤销配对不会撤回数据。
- 使用代理时，设备互联需要「按需代理」并允许设备直连。全部代理不允许 CakeNet 互联或单独查询内网 DNS。临时网络保护不保证应对保护服务被强制关闭、系统故障或高权限恶意程序。
- Mac 使用单次授权的辅助程序配置 utun、临时路由和 DNS。桌面程序及 Xray 均以普通用户身份运行。macOS 的已有连接、独立 DNS、接口绑定、更精确的路由和其他网络工具可能超出隧道范围。未完成真机验收，不能保证阻止全部泄漏。详见 [Mac 保护与恢复](docs/MACOS.md)。
- 网站共享按协议、主机和端口授权，包含该站点的全部路径。只有在网络和网站管理方允许的情况下使用。优先 HTTPS，核对地址与证书。HTTP 最后一段为明文。查询内网域名会把域名交给本侧内网 DNS，回答还需人工核对。
- 配对只验证设备。网站、Orca 和 SSH 各自负责账号与权限。网站可能按来源地址授予访问权限，不能假定一定会提示登录。两台电脑都应可信。临时回环入口只接受与专用浏览器实例匹配的连接。此检查不能防御已控制浏览器或拥有系统权限的本机程序。关闭窗口后在共享方停止授权。
- 不需要时请关闭 Orca 共享和系统远程登录。它们的网络监听独立于 CakeNet。SSH 请核对主机密钥，仅在系统终端输入凭据，慎用代理转发和 X11 转发。终端允许的网络操作由服务器策略决定。
- 直连掉线后仍会尝试恢复同一设备的有效授权。如设备遗失，请主动断开，在本机解除配对，并在 Orca 和各网站撤销权限。详情见[直连手册](docs/DIRECT.md)。

## Reporting in English

Use [private vulnerability reporting](https://github.com/CakeZH/CakeNet/security/advisories/new) for security issues. If unavailable, open a public issue requesting a private contact without including any details. Provide the version, Windows edition and a minimal example with synthetic addresses. Never attach a real subscription, token, database, device address or an unredacted profile.
