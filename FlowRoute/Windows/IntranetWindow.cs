using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;
namespace FlowRoute;

// Separate InPrivate browser process with no desktop message bridge.
// The site keeps its real origin and the browser performs normal TLS checks.
internal sealed partial class IntranetWindow : Window
{
    private readonly WebView2 browser=new();
    private readonly IntranetSite site;
    private readonly int port;
    private readonly Func<bool> available;
    private readonly TextBlock line=new(){VerticalAlignment=VerticalAlignment.Center,TextTrimming=TextTrimming.CharacterEllipsis};
    private readonly Button refresh=new(){Content="重新加载",Padding=new Thickness(12,5,12,5),IsEnabled=false};
    private bool closed;
    internal IntranetWindow(Window owner,IntranetSite target,int local,Func<bool> valid)
    {
        if(local is <1024 or >65535||IntranetSite.Parse(target.Origin)!=target)throw new InvalidDataException("网站入口无效。");
        site=target;port=local;available=valid;
        Owner=owner;Icon=owner.Icon;Title=target.Origin+"  ·  Mac 直连  ·  CakeNet";
        Width=Math.Min(1140,SystemParameters.WorkArea.Width-40);Height=Math.Min(812,SystemParameters.WorkArea.Height-40);
        WindowStartupLocation=WindowStartupLocation.CenterOwner;MinWidth=450;MinHeight=370;
        var root=new DockPanel{Background=Brushes.White};
        var header=new DockPanel{Margin=new Thickness(16,10,16,10)};
        DockPanel.SetDock(refresh,Dock.Right);header.Children.Add(refresh);
        header.Children.Add(line);DockPanel.SetDock(header,Dock.Top);
        root.Children.Add(header);root.Children.Add(browser);Content=root;
        line.Text="正在连接 "+site.Origin;
        refresh.Click+=(_,_)=>{if(available())browser.CoreWebView2?.Navigate(site.Origin+"/");};
        Closed+=(_,_)=>{closed=true;browser.Dispose();RemoveProfile();};
    }
    internal static bool Allowed(IntranetSite site,string raw)
    {
        if(!Uri.TryCreate(raw,UriKind.Absolute,out var uri)||uri.UserInfo!=""||uri.IdnHost!=site.Host||uri.Port!=site.Port)return false;
        return uri.Scheme==site.Scheme||uri.Scheme==(site.Scheme=="https"?"wss":"ws");
    }
    internal static string Arguments(int local)
    {
        if(local is <1024 or >65535)throw new InvalidDataException();
        return "--disable-background-networking --disable-quic --disable-extensions --force-webrtc-ip-handling-policy=disable_non_proxied_udp "+
            "--proxy-server=http://127.0.0.1:"+local.ToString(CultureInfo.InvariantCulture)+" --proxy-bypass-list=<-loopback> "+
            "--host-resolver-rules=\"MAP * ~NOTFOUND, EXCLUDE 127.0.0.1\"";
    }
    private string? profile;
    private Process? browserProcess;
    private Task cleanup=Task.CompletedTask;
    private void RemoveProfile()
    {
        if(profile is not string directory)return;
        var process=browserProcess;
        var root=Path.GetFullPath(Data.FileName("SiteBrowser"));
        profile=null;
        cleanup=Task.Run(async()=>{
            using(process)
            {
                if(process!=null)
                {
                    try{await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(18));}
                    catch{return;}
                }
            }
            for(int attempt=0;attempt<6;attempt++)
            {
                try
                {
                    // Only this window's randomly named directory under the private root.
                    string full=Path.GetFullPath(directory);
                    if(Path.GetDirectoryName(full)!=root||!Guid.TryParseExact(Path.GetFileName(full),"N",out _)||
                        !Directory.Exists(full)||File.GetAttributes(root).HasFlag(FileAttributes.ReparsePoint)||
                        File.GetAttributes(full).HasFlag(FileAttributes.ReparsePoint))return;
                    Directory.Delete(full,true);
                    return;
                }
                catch(IOException){}
                catch(UnauthorizedAccessException){}
                await Task.Delay(200*(attempt+1));
            }
        });
    }
    internal async Task Open(Func<int,long,Task> bind)
    {
        Show();
        try
        {
            var root=Data.FileName("SiteBrowser");
            LinkProcess.PrivateArea(root);
            var dir=profile=Path.Combine(root,Data.Id());
            var env=await CoreWebView2Environment.CreateAsync(null,dir,new CoreWebView2EnvironmentOptions(Arguments(port)));
            if(closed){RemoveProfile();return;}
            var options=env.CreateCoreWebView2ControllerOptions();
            options.IsInPrivateModeEnabled=true;
            options.ProfileName="Private"+Data.Id();
            await browser.EnsureCoreWebView2Async(env,options);
            if(closed)return;
            var core=browser.CoreWebView2;
            browserProcess=Process.GetProcessById(checked((int)core.BrowserProcessId));
            if(!core.Profile.IsInPrivateModeEnabled)throw new InvalidOperationException();
            core.Settings.AreHostObjectsAllowed=false;
            core.Settings.IsWebMessageEnabled=false;
            core.Settings.AreDevToolsEnabled=false;
            core.Settings.IsPasswordAutosaveEnabled=false;
            core.Settings.IsGeneralAutofillEnabled=false;
            core.Settings.AreBrowserAcceleratorKeysEnabled=false;
            core.Settings.AreDefaultContextMenusEnabled=false;
            core.Settings.AreDefaultScriptDialogsEnabled=false;
            core.LaunchingExternalUriScheme+=(_,e)=>e.Cancel=true;
            core.NewWindowRequested+=(_,e)=>e.Handled=true;
            core.DownloadStarting+=(_,e)=>e.Cancel=true;
            core.PermissionRequested+=(_,e)=>e.State=CoreWebView2PermissionState.Deny;
            core.ClientCertificateRequested+=(_,e)=>{e.Cancel=true;e.Handled=true;};
            bool badCertificate=false;
            core.ServerCertificateErrorDetected+=(_,e)=>{e.Action=CoreWebView2ServerCertificateErrorAction.Cancel;badCertificate=true;};
            core.NavigationStarting+=(_,e)=>{
                if(!available()||!Allowed(site,e.Uri)){e.Cancel=true;line.Text="仅允许已共享的网站。其他域名和端口已拦截。";}
            };
            core.AddWebResourceRequestedFilter("*",CoreWebView2WebResourceContext.All,CoreWebView2WebResourceRequestSourceKinds.All);
            core.WebResourceRequested+=(_,e)=>{
                if(!available()||!Allowed(site,e.Request.Uri))
                    e.Response=env.CreateWebResourceResponse(null,403,"Not shared","Cache-Control: no-store");
            };
            core.NavigationCompleted+=(_,e)=>{
                if(badCertificate){badCertificate=false;line.Text="证书未通过验证，已阻止连接。";return;}
                if(e.IsSuccess)line.Text=site.Origin+"    ·    Mac 直连    ·    "+(site.Scheme=="https"?"独立登录窗口":"明文 HTTP，请勿输入敏感信息");
                else if(e.WebErrorStatus!=CoreWebView2WebErrorStatus.OperationCanceled)
                    line.Text="无法加载。请检查对方的网页共享、证书和设备连接。";
            };
            if(!available()||browserProcess.HasExited)throw new InvalidOperationException();
            await bind(browserProcess.Id,browserProcess.StartTime.ToFileTimeUtc());
            if(closed)return;
            if(!available()||browserProcess.HasExited)throw new InvalidOperationException();
            refresh.IsEnabled=true;
            core.Navigate(site.Origin+"/");
        }
        catch
        {
            if(closed)return;
            Close();throw new InvalidOperationException("无法打开独立登录窗口，请确认 Mac 仍在线并刷新页面。");
        }
    }
}
