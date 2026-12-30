# CakeNet for Windows

[Published releases](https://github.com/CakeZH/CakeNet/releases) · [中文主页](https://github.com/CakeZH/CakeNet#readme) · [Build notes in Chinese](https://github.com/CakeZH/CakeNet/blob/main/BUILD.md) · [Security](../SECURITY.md)

CakeNet is a Windows x64 network manager with a Chinese interface. It can send different sites in one browser through different network paths. It also offers optional app-level connectivity over Tailscale. This preview does not include any proxy service, subscription, credentials or personal profiles.

## Quick start

1. Use the Windows x64 ZIP for your version and its matching `SHA256SUMS.txt`. The package for this guide is `CakeNet-0.11.0-preview.2-win-x64.zip`. GitHub's Source code downloads contain no executable. Compare the ZIP's SHA-256 with the matching entry before opening it. This checks file integrity only. The preview is unsigned. Keep system protections enabled.
2. Extract the ZIP to a new folder. On Windows 10 or 11 x64, launch `CakeNet.exe` as a normal user. Install Microsoft's [WebView2 Evergreen Runtime](https://developer.microsoft.com/microsoft-edge/webview2/) for x64 if it is missing. The .NET runtime is included.
3. Use **订阅地址** for a trusted HTTPS subscription, **分享链接** for share links, or **从 v2rayN 导入** to import supported local profiles read-only. After adding a subscription, open **订阅与分组** and press **更新** to fetch it. Select a node with **选用**.
4. Under **分流规则**, choose **全部代理** to route ordinary public traffic through the node, or **按需代理** to select applications and site groups. The latter uses your local connection by default. **试试规则** previews a decision offline.
5. Exit other global proxy clients first. **开启代理** asks for Windows elevation and starts a TUN session. Wait for **代理已开启**. Use **关闭代理** to return control to Windows. To exit, use **退出** on the tray icon. Save your work before switching networks.

Direct connections can reveal your public IP. Cached connections, hidden hostnames and app-specific DNS can affect site matching. The app restricts outbound IPv6 during proxy use. A lost protection process can lift temporary network restrictions. Do not rely on this preview as a permanent firewall or an anonymity guarantee. Test it first on a computer you can reach locally.

## Optional device connections

**设备互联** can be used without a proxy or a proxy subscription. Sign in to Tailscale on both devices with the same account. The embedded client is application-scoped. Orca project access requires separate pairing and permission in Orca. An existing remote session can be interrupted when changing routes. Do not switch off your only remote connection.

### SSH from one Mac to one private server (0.11)

Only use this feature with permission from the network and server owners. Windows needs a single Wi-Fi or Ethernet uplink with access to the server on TCP 22. The selected Mac must be online in the same personal Tailscale account and allowed to reach the embedded device on TCP 2222.

Under **内网 SSH**, **保存命令** saves one command such as `ssh -C team.member+role@ssh.example.org` encrypted for this Windows account. Saving does not trigger DNS or connect to the server. On the trusted network, click **获取内网地址** and confirm the single private IPv4 address. With the proxy on, only the Windows DNS cache is checked. Use **管理** to pin a verified IPv4 manually or delete the saved command. **复制原命令** copies the original direct command, including the requested flags.

1. Connect **内置 Tailscale** in **设备互联**. Under **内网 SSH**, choose **开启**. With a saved destination, select your Mac and verify the server. Compression is retained if requested. SSH agent and X11 forwarding require a fresh opt-in for each session. Only enable these options on trusted servers. To connect manually, select **临时连接其他服务器** under **管理** if you already saved a command. Select your Mac and enter the server's private IPv4 address. Choose **已有 SSH 别名** to use an existing Mac SSH alias, or **服务器用户名** to supply a login name.
2. Verify the device and destination, then confirm. Use **复制 SSH 命令** to copy the command. Transfer it privately to the selected Mac. Run it there and check the server's host key fingerprint through a trusted independent channel. SSH authentication and keys stay on the Mac. Windows needs no new SSH account or login service.
3. Use **停止** or **停止内网 SSH** in the tray to disconnect. This authorization lasts at most eight hours and ends on exit. Recheck the destination before reconnecting after a network change.

During either proxy mode, this specific server connection still uses the Windows physical network. Other public traffic follows your proxy settings. This feature does not share a subnet. Changing network paths can interrupt active sessions. [More details in Chinese](GUIDE.md#用-mac-登录内网-ssh-服务器).

## Help and privacy

**偏好设置 → 本机自检** shows the exact short diagnostic summary you can copy. It is not submitted automatically. Never post subscription URLs, pairing codes, tokens, private addresses, logs containing credentials or your profile directory. See the [data handling notes](../PRIVACY.md).

Exit the old version before upgrading. Removing the application folder leaves the per-user data in `%LOCALAPPDATA%\CakeNet` or the legacy `%LOCALAPPDATA%\FlowRoute` directory. Save received files and sign out of the embedded client before clearing any data.

## License

CakeNet's own work is source-available under [MITNC-1.0](../LICENSE). The license excludes Anthropic, PBC and other covered parties. Section 2(c) addresses independent users and their tools. This is not an OSI open-source license. [Third-party terms](../Licenses/README.md) apply separately.
