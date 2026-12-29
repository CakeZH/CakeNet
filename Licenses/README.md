# Third-party notices for CakeNet 0.11.0-preview.1

The [CakeNet license](../LICENSE) applies to original project material. This distribution includes separately licensed software, notices, data and artwork. CakeNet's exclusion clause does not change the licenses of those components. The portable archive includes this notice folder and the project license.

CakeNet runs the unmodified Xray-core v26.12.22 Windows x64 executable as a separate child process. Xray-core is available under MPL 2.0. The license is included in Xray-MPL-2.0.txt. The source for this exact release is available at [XTLS/Xray-core v26.12.22](https://github.com/XTLS/Xray-core/tree/v26.12.22) and as a [source archive](https://github.com/XTLS/Xray-core/archive/refs/tags/v26.12.22.zip). The [release binaries](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22) include Wintun. The unchanged x64 Wintun binary is used by Xray for the protected device connection. See Wintun.txt.

The embedded service lists use a filtered and supplemented selection from [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community/tree/4cd51a28285acfbbc095d6e1d92dd625b9e365f0) under the MIT license. The original notice and permission terms are in [Domain-List-Community.txt](Domain-List-Community.txt).

The UI uses [Lucide](https://lucide.dev) 1.96.0 icons and associated Feather-derived icons, with license terms in Lucide.txt. Installed application icons are loaded from local executables by Windows at run time.

The desktop shell uses the .NET 10.0.16 Windows Desktop runtime and the Microsoft.Web.WebView2 1.0.4258.31 SDK. License and notice files are included in this directory. The WebView2 browser runtime is supplied by the operating environment.

CakeNet is an independent project. It does not bundle the v2rayN GUI or its database. No personal proxy profile, subscription or production credentials are included in the build.

The bundled Windows connectivity host uses [Tailscale tsnet v1.106.8](https://github.com/tailscale/tailscale/tree/v1.106.8) under BSD-3-Clause, Go 1.27.5 and their linked dependencies. See Embedded-Notices.txt. The build omits Windows shell integration and adds a local, time-limited same-user consent check to incoming transfers. See the MeshCore directory in the source archive for these adaptations.

CakeNet can also work with an independently installed [official Tailscale desktop client](https://tailscale.com/download). It does not include the desktop client, credentials, or a pre-authorized device. This independent project is not endorsed by Tailscale.

Orca interoperability uses a separately installed [Orca desktop application](https://orca.dev/). CakeNet does not distribute Orca binaries or source code, issue Orca access links or provide an Orca account. Orca retains control of pairing, project permissions and revocation.
