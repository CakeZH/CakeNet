# 安全问题与反馈

本说明适用于 v0.11.0-preview.2，面向 Windows x64。请先检查[发布页](https://github.com/CakeZH/CakeNet/releases)，在获准且可恢复网络的设备上复现问题。

**可能涉及漏洞、凭据泄露、权限或错误外联时，请使用 [GitHub 私密安全报告](https://github.com/CakeZH/CakeNet/security/advisories/new)。** 如果该入口暂不可用，请在普通 Issue 中只请求私下联络，切勿公开细节。

可以提供版本、预期行为、实际行为、是否使用按需代理和必要的模拟配置。使用 `example.org`、`.invalid` 或示例数据代替真实服务。不要提交真实节点、订阅链接、密钥、设备登录码、配对链接、收件文件、数据库、原始日志或整个配置目录。

普通界面问题请使用 [Issues](https://github.com/CakeZH/CakeNet/issues/new/choose)。可先在「偏好设置 → 本机自检」确认摘要内容。程序不会自动发起报告。

## 使用边界

- 发布包尚未签名。请核对来源和散列值，保持 Windows 防火墙、防病毒和 SmartScreen 启用。仅在主动开启代理时批准预期的管理员请求。
- 使用单一远程会话时不要切换 VPN 或停止唯一的互联通道。使用公司设备前请先确认组织政策。
- 分流规则可能受独立解析、缓存和应用代联网影响。保护进程或过滤服务停止后，临时规则可能解除。不要依赖它实现永久隔离。
- 开启「内网 SSH」前核对指定 Mac、目标和网络授权。这个临时许可在全部代理和按需代理中都允许 Windows 经本地网络连接指定的服务器端口 22。不要公开命令、在 Windows 导入 Mac 的 SSH 私钥或关闭主机密钥检查。请核实服务器指纹，看到密钥变更时停止并联系管理员。
- 保存 SSH 命令或地址不会授权任何设备。请在可信内网获取地址，并核对域名、地址和主机指纹。开启通道时默认关闭 SSH 代理和 X11 转发。「复制原命令」会保留原有选项，`-A` 或 `-Y` 会扩大远端权限，请先阅读 [OpenSSH 转发风险说明](https://man.openbsd.org/ssh.1)。
- 任何能在已授权 Mac 上使用该网络的进程都可能尝试登录。请保护该设备和登录凭据，按需限制 Tailscale 访问策略。开放的 SSH 会话可执行哪些操作取决于目标服务器的访问控制。用完从托盘停止内网 SSH。Windows 不需要为此开启系统远程登录、IP 转发或新的防火墙入站端口。
- 只有明确授权的测试设备才可以接收文件、发起项目访问或远程桌面连接。配对和授权应在相关产品中撤销。

## Reporting in English

Use [private vulnerability reporting](https://github.com/CakeZH/CakeNet/security/advisories/new) for security issues. If unavailable, open a public issue requesting a private contact without including any details. Provide the version, Windows edition and a minimal example with synthetic addresses. Never attach a real subscription, token, database, device address or an unredacted profile.
