# Third-party notices for CakeNet 0.12.0-preview.1

The [CakeNet license](../LICENSE) applies to original project material. This distribution includes separately licensed software, notices, data and artwork. CakeNet's exclusion clause does not change the licenses of those components. The portable archive includes this notice folder and the project license.

CakeNet runs an unmodified Xray-core v26.12.22 executable for Windows x64, macOS arm64 or macOS x64 as a separate child process. Xray-core is available under MPL 2.0. The license is included in Xray-MPL-2.0.txt. The source for this exact release is available at [XTLS/Xray-core v26.12.22](https://github.com/XTLS/Xray-core/tree/v26.12.22) and as a [source archive](https://github.com/XTLS/Xray-core/archive/refs/tags/v26.12.22.zip). The [release binaries](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22) include Wintun. The unchanged x64 Wintun binary is used by Xray for the protected device connection. See Wintun.txt.

The embedded service lists use a filtered and supplemented selection from [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community/tree/4cd51a28285acfbbc095d6e1d92dd625b9e365f0) under the MIT license. The original notice and permission terms are in [Domain-List-Community.txt](Domain-List-Community.txt).

The UI uses [Lucide](https://lucide.dev) 1.96.0 icons and associated Feather-derived icons, with license terms in Lucide.txt. Installed application icons are loaded from local executables by Windows at run time.

The desktop shell uses the .NET 10.0.16 Windows Desktop runtime and the Microsoft.Web.WebView2 1.0.4258.31 SDK. License and notice files are included in this directory. The WebView2 browser runtime is supplied by the operating environment.

CakeNet is an independent project. It does not bundle the v2rayN GUI or its database. No personal proxy profile, subscription or production credentials are included in the build.

The Windows and macOS direct clients are built from NativeLink with Go 1.27.5 and separately licensed packages, including the OpenZiti Go SDK for optional zrok transport, smux, go-winio, go-macos/keychain and go-macos/objc. [Embedded-Notices.txt](Embedded-Notices.txt) contains the Go runtime license and notices for dependencies linked on either platform. The version and checksum manifests are in NativeLink/go.mod and NativeLink/go.sum. The Mac application includes two original Xray builds. The official macOS archives and executables are hash-pinned in NativeLink/build.ps1. The application does not bundle Wintun, WebView2 or a browser.

Orca interoperability uses a separately installed [Orca desktop application](https://orca.dev/). CakeNet does not distribute Orca binaries or source code, issue Orca access links or provide an Orca account. Orca retains control of pairing, project permissions and revocation.
