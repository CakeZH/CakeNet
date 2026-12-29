using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;
namespace FlowRoute;

internal sealed record PrivacySite(string Id,string Name,string Url,string Title,string Hint)
{
    // Limit top-level navigation to this provider. The test itself needs cross-origin
    // HTTP, DNS and WebRTC probes, but it never gets access to the desktop bridge.
    internal bool Allows(string raw)
    {
        if(!Uri.TryCreate(raw,UriKind.Absolute,out var url)||url.Scheme!="https"||url.Port!=443||url.UserInfo.Length>0)return false;
        string host=new Uri(Url).IdnHost;
        static string Bare(string host)=>host.StartsWith("www.",StringComparison.Ordinal)?host[4..]:host;
        return Bare(url.IdnHost)==Bare(host);
    }
}
internal static class PrivacySites
{
    internal static readonly IReadOnlyList<PrivacySite> List=Array.AsReadOnly(new PrivacySite[]{
        new("ip","IPCheck.ing","https://ipcheck.ing/","出口 IP","先看公网 IP 和地区。全部代理时应显示节点出口。"),
        new("score","Ping0","https://ping0.cc/","IP 纯净度","查看风险评分、运营商和 IP 类型。分数仅供参考。"),
        new("risk","IPQualityScore","https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test","IP 信誉","交叉核对风险记录，以及是否被识别为代理或 VPN。"),
        new("dns","DNSLeakTest","https://www.dnsleaktest.com/","DNS 泄露","点 Standard test。留意是否出现本地宽带运营商。"),
        new("ipv6","Test-IPv6","https://test-ipv6.com/","IPv6 泄露","开启后预期没有公网 IPv6。这里显示 IPv6 不可用是正常的。"),
        new("rtc","BrowserLeaks","https://browserleaks.com/webrtc","WebRTC 泄露","对比公网地址，注意是否额外出现本机宽带的公网 IP。")
    });
    internal static PrivacySite Get(string id)=>List.SingleOrDefault(s=>s.Id==id)
        ??throw new InvalidOperationException("请选择列表中的检测网站。");
}

// Each visit gets a distinct InPrivate profile, never the trusted local UI's browser.
internal sealed class PrivacyWindow:Window
{
    private readonly WebView2 browser=new();
    private readonly TextBlock state=new(){VerticalAlignment=VerticalAlignment.Center,FontSize=13,
        Foreground=new SolidColorBrush(Color.FromRgb(51,65,85)),TextTrimming=TextTrimming.CharacterEllipsis};
    private readonly Button reload=new(){Content="重新检测",Margin=new Thickness(10,0,0,0),Padding=new Thickness(12,5,12,5),IsEnabled=false};
    private readonly PrivacySite site;
    private readonly bool active;
    private readonly Func<bool> permitted;
    private bool closed;
    internal PrivacyWindow(Window owner,PrivacySite entry,bool enabled,Func<bool>? networkReady=null)
    {
        site=entry;active=enabled;
        permitted=networkReady??(()=>true);
        Owner=owner;Icon=owner.Icon;Title=entry.Title+"  ·  "+entry.Name+"  ·  CakeNet";
        Width=Math.Min(1080,SystemParameters.WorkArea.Width-36);MinWidth=500;
        Height=Math.Min(790,SystemParameters.WorkArea.Height-38);MinHeight=390;
        WindowStartupLocation=WindowStartupLocation.CenterOwner;
        var host=new DockPanel{Background=Brushes.White};
        var header=new DockPanel{Margin=new Thickness(16,10,16,10)};
        DockPanel.SetDock(reload,Dock.Right);
        header.Children.Add(reload);header.Children.Add(state);
        DockPanel.SetDock(header,Dock.Top);
        host.Children.Add(header);host.Children.Add(browser);Content=host;
        reload.Click+=(_,_)=>browser.CoreWebView2?.Navigate(site.Url);
        state.Text="正在打开独立检测窗口…";
        Closed+=(_,_)=>{closed=true;browser.Dispose();};
    }
    private string Detail=>
        (active?"代理已开启":"代理已关闭")+"   ·   "+new Uri(site.Url).Host+"   ·   "+site.Hint;
    internal async Task OpenAsync(bool offline=false)
    {
        if(offline){ShowInTaskbar=false;WindowStartupLocation=WindowStartupLocation.Manual;Left=-9000;Top=-9000;ShowActivated=false;}
        Show();
        try
        {
            var env=await CoreWebView2Environment.CreateAsync(null,Data.FileName("TestBrowser"),
                new CoreWebView2EnvironmentOptions("--disable-background-networking --disable-features=msEdgeSidebarV2"));
            if(closed)return;
            var options=env.CreateCoreWebView2ControllerOptions();
            options.ProfileName="Test"+Data.Id();
            options.IsInPrivateModeEnabled=true;
            await browser.EnsureCoreWebView2Async(env,options);
            if(closed)return;
            var core=browser.CoreWebView2;
            if(!core.Profile.IsInPrivateModeEnabled)throw new InvalidOperationException();
            core.Settings.IsWebMessageEnabled=false;
            core.Settings.AreHostObjectsAllowed=false;
            core.Settings.AreDevToolsEnabled=false;
            core.Settings.AreDefaultContextMenusEnabled=false;
            core.Settings.AreBrowserAcceleratorKeysEnabled=false;
            core.Settings.IsPasswordAutosaveEnabled=false;
            core.Settings.IsGeneralAutofillEnabled=false;
            core.Settings.AreDefaultScriptDialogsEnabled=false;
            core.NewWindowRequested+=(_,e)=>e.Handled=true;
            core.PermissionRequested+=(_,e)=>e.State=CoreWebView2PermissionState.Deny;
            core.BasicAuthenticationRequested+=(_,e)=>e.Cancel=true;
            core.ClientCertificateRequested+=(_,e)=>{e.Cancel=true;e.Handled=true;};
            core.DownloadStarting+=(_,e)=>e.Cancel=true;
            core.LaunchingExternalUriScheme+=(_,e)=>e.Cancel=true;
            core.NavigationStarting+=(_,e)=>{e.Cancel=!permitted()||!site.Allows(e.Uri);};
            core.AddWebResourceRequestedFilter("*",CoreWebView2WebResourceContext.All);
            core.WebResourceRequested+=(_,e)=>{
                if(!permitted())e.Response=env.CreateWebResourceResponse(null,403,"Connection changed","Cache-Control: no-store");
            };
            core.NavigationCompleted+=(_,e)=>state.Text=e.IsSuccess?Detail:"页面暂时无法加载。可返回检测页，选择在浏览器中打开。";
            state.Text=Detail;
#if DEBUG
            if(offline)
            {
                var finished=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                core.WebResourceRequested+=(_,e)=>e.Response=env.CreateWebResourceResponse(
                    new MemoryStream(Encoding.UTF8.GetBytes("<!doctype html><title>Offline fixture</title>")),200,"OK","Content-Type: text/html");
                core.NavigationCompleted+=(_,e)=>finished.TrySetResult(e.IsSuccess);
                core.Navigate(site.Url);
                if(!await finished.Task.WaitAsync(TimeSpan.FromSeconds(8))||core.DocumentTitle!="Offline fixture"||
                    core.Settings.IsWebMessageEnabled||core.Settings.AreHostObjectsAllowed)
                    throw new InvalidOperationException("隔离检测窗口测试失败。");
                return;
            }
#endif
            if(offline||!permitted())throw new InvalidOperationException();
            reload.IsEnabled=true;
            core.Navigate(site.Url);
        }
        catch
        {
            if(closed)return;
            Close();
            throw new InvalidOperationException("无法打开独立窗口。可以在检测页选择用浏览器打开。");
        }
    }
}
