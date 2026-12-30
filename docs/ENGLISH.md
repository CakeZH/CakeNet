# CakeNet for Windows and Mac

[Published releases](https://github.com/CakeZH/CakeNet/releases) · [中文主页](https://github.com/CakeZH/CakeNet#readme) · [Build notes in Chinese](https://github.com/CakeZH/CakeNet/blob/main/BUILD.md) · [Security](../SECURITY.md)

Both desktop clients include their own node catalog, subscription manager, latency tests, full and selective proxy modes, and optional direct pairing with one peer. Neither package includes personal profiles or subscriptions. See the [preview release](https://github.com/CakeZH/CakeNet/releases/tag/v0.15.0-preview.1).

## Quick start

1. Use the Windows x64 ZIP for your version and its matching `SHA256SUMS.txt`. The package for this guide is `CakeNet-0.15.0-preview.1-win-x64.zip`. GitHub's Source code downloads contain no executable. Compare the ZIP's SHA-256 with the matching entry before opening it. This checks file integrity only. The preview is unsigned. Keep system protections enabled.
2. Extract the ZIP to a new folder. On Windows 10 or 11 x64, launch `CakeNet.exe` as a normal user. Install Microsoft's [WebView2 Evergreen Runtime](https://developer.microsoft.com/microsoft-edge/webview2/) for x64 if it is missing. The .NET runtime is included.
3. Use **订阅地址** for a trusted HTTPS subscription, **分享链接** for share links, or **从 v2rayN 导入** to import supported local profiles read-only. After adding a subscription, open **订阅与分组** and press **更新** to fetch it. Select a node with **选用**.
4. Under **分流规则**, choose **全部代理** to route ordinary public traffic through the node, or **按需代理** to select applications and site groups. The latter uses your local connection by default. **试试规则** previews a decision offline.
5. Exit other global proxy clients first. **开启代理** asks for Windows elevation and starts a TUN session. Wait for **代理已开启**. Use **关闭代理** to return control to Windows. To exit, use **退出** on the tray icon. Save your work before switching networks.

Direct connections can reveal your public IP. Cached connections, hidden hostnames and app-specific DNS can affect site matching. The app restricts outbound IPv6 during proxy use. A lost protection process can lift temporary network restrictions. Do not rely on this preview as a permanent firewall or an anonymity guarantee. Test it first on a computer you can reach locally.

Selective mode reuses valid DNS answers in memory for the current proxy session. It can warm up the encrypted resolver connection with a fixed query for `example.net`. New names and expired records still require a lookup through the same proxy and resolver. The recurring `example.com` check always uses an uncached query. Full proxy mode keeps the core DNS cache disabled.

## Mac proxy and pairing

The universal Mac app targets macOS 13 or later. It was cross-built on Windows. It has no Apple Developer ID signature or notarization and has not been tested on a physical Mac. Verify the ZIP and follow your organization’s software verification requirements. Retain a working fallback. The 0.12 direct pairing format is unchanged.

Quit the previous version in the menu bar, install CakeNet.app in Applications and open it. In **节点与订阅 → 添加节点**, add your own HTTPS subscription, supported share links or a local v2rayN database. Choose **一键测延迟** to measure HTTPS latency through your nodes, then **选用**. Set **分流规则** and choose **网络连接 → 开启代理**. Only approve the expected macOS system dialog. Closing the tab leaves the app running. The menu bar provides a stop command.

The temporary Mac helper creates a utun interface, routes and a supplemental resolver. Xray runs without administrator privileges. Existing connections, scoped DNS, interface-bound traffic and more specific routes may remain outside the tunnel. Check your actual egress, DNS and IPv6. Stop sensitive traffic before changing settings. See the [Mac guide](MACOS.md).

## Send a library from Windows to Mac

Upgrade both clients to 0.15 and connect the paired devices. On Windows open **设备互联 → 发送到 Mac** and verify the Mac fingerprint. On the Mac check the sender fingerprint and counts, then choose **确认合并** within two minutes. Only send to a trusted Mac authorized to use every credential. The transfer includes node secrets, complete subscription URLs, groups, chains, aliases and favorites. It uses the existing authenticated connection. The preview sends one snapshot per confirmation. Existing entries and the current selection stay intact. New subscriptions default to manual updates. Changes and deletions do not propagate automatically. Unpairing leaves the received copy in place.

## Direct connections

1. On Windows choose **设备互联 → 开始配对**. On Mac select the local Wi-Fi or Ethernet address. Exchange the two public pairing codes privately. Compare the four fingerprint groups against the other display before accepting each device.
2. Start both ends. Direct connections use TCP 48531 on the Mac. For optional fallback, disconnect the device link, open relay settings on each device and enter the zrok2 enable command for the same trusted account. Start both ends. When direct access is unavailable, CakeNet tries a closed private zrok share with the same pinned device certificates. The provider sees connection metadata. The account token grants account management access. Only use it on trusted devices. No separate client is required.
3. On each device using the proxy, choose **按需代理** and enable **设备直连** on Windows or **允许设备直连** on Mac. Full mode suspends the peer link. Direct peers may see your public IP.
4. To share an authorized intranet site choose **添加网站** on the side that can reach it. Enter its origin, confirm its private address and review the grant. The entire origin, including all paths, is available to the other device. Select **打开网页** on that device and sign in using your own credentials. Use HTTPS. HTTP is plaintext on the last hop. Opening a shared site on a Mac requires a signed copy of Chrome, Edge, Brave or Chromium in /Applications.
5. Each private window serves one origin. Cross-origin sign-in and external resources may fail. The temporary loopback entry checks which browser process owns each connection. Both devices and browsers must be trusted. Use **停止共享** to revoke access. Grants expire within eight hours. Short outages may recover automatically. Reopening a connection does not guarantee that an in-progress session will survive.

Only enable Orca or SSH if explicitly authorized. Their own authentication and access controls still apply. Use the local Orca address `127.0.0.1:17668` on each side after enabling the feature. For an authorized SSH service on the Windows network, open the dedicated Mac entry at `127.0.0.1:2222`. Use the command prepared on Windows and verify the actual server key in the terminal. For the reverse direction, Mac Remote Login must be explicitly authorized first. See the [direct connection guide](DIRECT.md).

## Help and privacy

**偏好设置 → 本机自检** shows the exact short diagnostic summary you can copy. It is not submitted automatically. Never post subscription URLs, pairing codes, tokens, private addresses, logs containing credentials or your profile directory. See the [data handling notes](../PRIVACY.md).

Exit before upgrading. Removing the application leaves per-user data under `%LOCALAPPDATA%\CakeNet` or `%LOCALAPPDATA%\FlowRoute` on Windows, and in `~/Library/Application Support/CakeNet` and the login keychain on Mac. Remove unneeded pairings on each side and revoke permissions within individual applications.

## License

CakeNet's own work is source-available under [MITNC-1.0](../LICENSE). The license excludes Anthropic, PBC and other covered parties. Section 2(c) addresses independent users and their tools. This is not an OSI open-source license. [Third-party terms](../Licenses/README.md) apply separately.
