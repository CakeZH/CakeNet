using System.Windows;
using System.Windows.Interop;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;
using Forms=System.Windows.Forms;
using System.Windows.Threading;
using System.Reflection;
using System.ComponentModel;
namespace FlowRoute;

internal sealed partial class Desktop : Window
{
    const string Origin="https://cakenet.invalid/";
    private readonly WebView2 surface=new();
    private readonly Controller app=new();
    private readonly Forms.NotifyIcon? tray;
    private readonly Forms.ToolStripMenuItem? stopItem;
    private readonly Forms.ToolStripMenuItem? orcaItem,sshItem,macItem;
    private readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromSeconds(3)};
    private readonly SemaphoreSlim gate=new(1,1);
    private bool exiting,wasReady;
    private PrivacyWindow? privacy;
    private string? supportText;
    private void ClosePrivacy(){privacy?.Close();privacy=null;}
    private readonly string? capture;
    private readonly Forms.ContextMenuStrip? menu;
    private System.Drawing.Icon icon=null!;
    private Stream iconStream=null!;
    private void SetAppIcon(string id)
    {
        if(!UserOptions.IsIcon(id))throw new InvalidDataException("图标选项无效。");
        var newStream=Assembly.GetExecutingAssembly().GetManifestResourceStream("FlowRoute.UI."+id+".ico")!;
        var fresh=new System.Drawing.Icon(newStream,32,32);
        var bitmap=Imaging.CreateBitmapSourceFromHIcon(fresh.Handle,Int32Rect.Empty,System.Windows.Media.Imaging.BitmapSizeOptions.FromEmptyOptions());
        bitmap.Freeze();
        Icon=bitmap;
        if(tray!=null)tray.Icon=fresh;
        icon?.Dispose();iconStream?.Dispose();
        icon=fresh;iconStream=newStream;
    }
    internal Desktop(string? capturePath)
    {
        capture=capturePath;
        Title="CakeNet";
        Width=1120;Height=766;MinWidth=860;MinHeight=600;
        WindowStartupLocation=WindowStartupLocation.CenterScreen;
        if(capture!=null){WindowStartupLocation=WindowStartupLocation.Manual;Left=-8000;Top=-8000;ShowInTaskbar=false;ShowActivated=false;}
        else
        {
            Width=Math.Min(Width,SystemParameters.WorkArea.Width-22);
            Height=Math.Min(Height,SystemParameters.WorkArea.Height-24);
        }
        Background=System.Windows.Media.Brushes.White;
        SetAppIcon(app.Options.Icon);
        if(capture==null)
        {
            menu=new Forms.ContextMenuStrip();
            menu.Items.Add("打开 CakeNet",null,(_,_)=>ShowMain());
            stopItem=(Forms.ToolStripMenuItem)menu.Items.Add("关闭代理",null,async(_,_)=>await StopNow());
            macItem=(Forms.ToolStripMenuItem)menu.Items.Add("停止 Mac 会话",null,(_,_)=>{app.Link.RevokeMac();RefreshTray();});
            orcaItem=(Forms.ToolStripMenuItem)menu.Items.Add("停止 Orca 互联",null,async(_,_)=>await EndOrcaLink());
            sshItem=(Forms.ToolStripMenuItem)menu.Items.Add("停止内网 SSH",null,async(_,_)=>await EndSshLink());
            menu.Items.Add("断开设备互联",null,async(_,_)=>{
                app.Link.Interrupt();CloseSites();
                await gate.WaitAsync();
                try{await app.Link.Close();mesh?.Clear();RefreshTray();surface.CoreWebView2?.PostWebMessageAsJson("""{"event":"refresh"}""");}
                finally{gate.Release();}
            });
            menu.Items.Add(new Forms.ToolStripSeparator());
            menu.Items.Add("退出",null,(_,_)=>{exiting=true;Close();});
            tray=new(){Text="CakeNet · 代理已关闭",Icon=icon,Visible=true,ContextMenuStrip=menu};
            tray.DoubleClick+=(_,_)=>ShowMain();
            System.Windows.SystemParameters.StaticPropertyChanged+=SystemChanged;
            app.ProtectionChanged+=ProtectionChanged;
            RefreshTray();
        }
        Content=surface;
        Loaded+=async(_,_)=>await Initialize();
        Closing+=ClosingWindow;
        timer.Tick+=async(_,_)=>
        {
            if(!gate.Wait(0))return;
            try
            {
                app.Poll();
                if(app.Link.IsOpen)SiteCheck(await app.Link.Read());else CloseSites();
                RefreshTray();
            }
            catch{ }
            finally{gate.Release();}
        };
    }
    private void SystemChanged(object? sender,PropertyChangedEventArgs e)
    {
        if(e.PropertyName=="WorkArea" && WindowState==WindowState.Normal && IsVisible)
        {
            Left=Math.Min(Left,SystemParameters.WorkArea.Right-90);
            Top=Math.Min(Top,SystemParameters.WorkArea.Bottom-50);
        }
    }
    internal void ShowMain()
    {
        Show();
        if(WindowState==WindowState.Minimized) WindowState=WindowState.Normal;
        Activate();
    }
    private void ProtectionChanged()
    {
        if(Dispatcher.HasShutdownStarted)return;
        Dispatcher.BeginInvoke(()=>{
            if(exiting||app.Ready)return;
            CloseSites();
            ClosePrivacy();
            if(gate.CurrentCount!=0)
            {
                app.Poll();RefreshTray();
                surface.CoreWebView2?.PostWebMessageAsJson("""{"event":"refresh"}""");
            }
        });
    }
    private void RefreshTray()
    {
        if(tray==null||stopItem==null)return;
        if(wasReady&&!app.Ready)
        {
            ClosePrivacy();
            if(app.Held||!app.Active)
                tray.ShowBalloonTip(4000,"CakeNet",app.Held?"网络异常，已暂停外联。打开 CakeNet 查看。":"保护进程意外退出，请核对当前网络。",Forms.ToolTipIcon.Warning);
        }
        wasReady=app.Ready;
        string status=!app.Active?"代理已关闭":app.Held?"外联已暂停":"代理已开启";
        bool live=app.Link.Orca?.Active==true;
        bool sharing=app.Link.SharingSsh;
        if(sshItem!=null)sshItem.Visible=sharing;
        if(macItem!=null)macItem.Visible=app.Link.UsingMac;
        var orcaStatus=app.Link.Orca?.Issue=="reconnecting"?" · Orca 等待恢复":" · Orca 通道已开启";
        var sshStatus=app.Link.Ssh?.Issue=="reconnecting"?" · SSH 等待恢复":" · 内网 SSH 已开启";
        tray.Text="CakeNet · "+status+(live&&!app.Held?orcaStatus:"")+(sharing&&!app.Held?sshStatus:"")+(app.Link.UsingMac&&!app.Held?" · Mac 会话":"");
        if(orcaItem!=null)orcaItem.Visible=live;
        stopItem.Enabled=app.Active;
    }
    private async Task EndSshLink()
    {
        // Revocation may not wait for a pending transfer or native dialog.
        var broker=app.Link.Broker;
        broker?.Cancel();
        RefreshTray();
        await gate.WaitAsync();
        try
        {
            if(broker!=null&&ReferenceEquals(app.Link.Broker,broker))await app.Link.StopSsh();
            RefreshTray();
            surface.CoreWebView2?.PostWebMessageAsJson("""{"event":"refresh"}""");
        }
        catch{MessageBox.Show(this,"已请求停止 SSH。请刷新设备状态。","CakeNet");}
        finally{gate.Release();}
    }
    private async Task EndOrcaLink()
    {
        await gate.WaitAsync();
        try
        {
            await app.Link.StopOrca();
            RefreshTray();
            surface.CoreWebView2?.PostWebMessageAsJson("""{"event":"refresh"}""");
        }
        catch{MessageBox.Show(this,"未能确认通道状态，请断开内置互联。","CakeNet");}
        finally{gate.Release();}
    }
    private async Task StopNow()
    {
        await gate.WaitAsync();
        try
        {
            ClosePrivacy();wasReady=false;app.Stop();await app.RefreshLinkRoute();RefreshTray();
            surface.CoreWebView2?.PostWebMessageAsJson("""{"event":"refresh"}""");
        }
        catch(Exception e){MessageBox.Show(this,e.Message,"CakeNet");}
        finally {gate.Release();}
    }
    private void ClosingWindow(object? sender,CancelEventArgs e)
    {
        if(capture==null && !exiting && app.Active && app.Settings.MinimizeOnClose)
        {
            e.Cancel=true;ClosePrivacy();Hide();return;
        }
        if(gate.CurrentCount==0 && capture==null)
        {
            e.Cancel=true;exiting=false;
            return;
        }
        exiting=true;
        app.ProtectionChanged-=ProtectionChanged;
        timer.Stop();ClosePrivacy();CloseSites();
        try { app.Dispose(); }
        catch(Exception error)
        {
            MessageBox.Show(this,"关闭时出现问题。请检查当前网络。\n"+error.Message,"CakeNet");
        }
        if(tray!=null) {tray.Visible=false;tray.Dispose();}
        menu?.Dispose();
        SystemParameters.StaticPropertyChanged-=SystemChanged;
        surface.Dispose();icon.Dispose();iconStream.Dispose();
    }
    private async Task Initialize()
    {
        try
        {
            var env=await CoreWebView2Environment.CreateAsync(null,Data.FileName("WebView"),
                new CoreWebView2EnvironmentOptions("--disable-background-networking --disable-features=msEdgeSidebarV2"));
            await surface.EnsureCoreWebView2Async(env);
            var core=surface.CoreWebView2;
            core.Settings.AreDevToolsEnabled=false;
            core.Settings.AreHostObjectsAllowed=false;
            core.Settings.AreDefaultContextMenusEnabled=false;
            core.Settings.AreBrowserAcceleratorKeysEnabled=false;
            core.Settings.IsStatusBarEnabled=false;
            core.Settings.IsZoomControlEnabled=false;
            core.Settings.IsPasswordAutosaveEnabled=false;
            core.Settings.IsGeneralAutofillEnabled=false;
            core.NewWindowRequested+=(_,e)=>e.Handled=true;
            core.PermissionRequested+=(_,e)=>e.State=CoreWebView2PermissionState.Deny;
            core.DownloadStarting+=(_,e)=>e.Cancel=true;
            core.NavigationStarting+=(_,e)=>e.Cancel=e.Uri!=Origin;
            core.AddWebResourceRequestedFilter("*",CoreWebView2WebResourceContext.All);
            core.WebResourceRequested+=(_,e)=>
            {
                string uri=e.Request.Uri;
                string file=uri==Origin?"index.html":uri.StartsWith(Origin,StringComparison.Ordinal)?uri[Origin.Length..]:"";
                var stream=file is "index.html" or "app.css" or "app.js" or "icons.js" or "latency.js" or "library.js" or "library.css" or "mesh.js" or "mesh.css" or "orca.js" or "orca.css" or "ssh.js" or "ssh.css" or "split.js" or "split.css" or "App.ico" or "Ink.ico" or "Cedar.ico" or "Clay.ico" or "Classic.ico"
                    ? Assembly.GetExecutingAssembly().GetManifestResourceStream("FlowRoute.UI."+file):null;
                string mime=file.EndsWith(".js")?"text/javascript":file.EndsWith(".css")?"text/css":file.EndsWith(".ico")?"image/x-icon":"text/html";
                e.Response=env.CreateWebResourceResponse(stream,stream==null?404:200,stream==null?"Not Found":"OK",
                    "Content-Type: "+mime+"; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self' data:; script-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
            };
            core.WebMessageReceived+=Dispatch;
            core.Navigate(Origin);
#if DEBUG
            if(capture!=null)
            {
                _=Dispatcher.InvokeAsync(async()=>{
                    await Task.Delay(95000);
                    if(surface.CoreWebView2!=null)
                    {
                        File.WriteAllText(Path.Combine(capture,"timeout.txt"),await core.ExecuteScriptAsync("document.body.innerText.substring(0,150)"));
                        exiting=true;Close();
                    }
                });
            }
#endif
            timer.Start();
        }
        catch(WebView2RuntimeNotFoundException e)
        {
            if(capture!=null)File.WriteAllText(Path.Combine(capture,"error.txt"),e.ToString());
            else
            {
                var open=MessageBox.Show(this,"缺少 Microsoft Edge WebView2 运行时。\n\n请从微软官网下载并安装 Evergreen 独立安装程序（x64），然后重新打开 CakeNet。\n\n是否在默认浏览器中打开微软下载页？",
                    "CakeNet · 需要 WebView2",MessageBoxButton.YesNo,MessageBoxImage.Information,MessageBoxResult.No);
                if(open==MessageBoxResult.Yes)
                {
                    const string url="https://developer.microsoft.com/microsoft-edge/webview2/";
                    try{Process.Start(new ProcessStartInfo(url){UseShellExecute=true})?.Dispose();}
                    catch{MessageBox.Show(this,"请在浏览器中打开\n"+url,"CakeNet");}
                }
            }
            exiting=true;Close();
        }
        catch(Exception e)
        {
            if(capture==null) MessageBox.Show(this,"无法打开界面。请确认已安装 Microsoft Edge WebView2 运行时。\n"+e.Message,"CakeNet");
            else File.WriteAllText(Path.Combine(capture,"error.txt"),e.ToString());
            exiting=true;Close();
        }
    }
    private async void Dispatch(object? sender,CoreWebView2WebMessageReceivedEventArgs e)
    {
        if(e.Source!=Origin || surface.CoreWebView2.Source!=Origin) return;
        using var doc=JsonDocument.Parse(e.WebMessageAsJson);
        var msg=doc.RootElement;
        if(!msg.TryGetProperty("id",out var key)||!key.TryGetInt32(out var id)) return;
        string action=msg.GetProperty("action").GetString()??"";
        await gate.WaitAsync();
        try
        {
            if(e.WebMessageAsJson.Length>8_000_000)throw new InvalidDataException("内容过大，请使用文件导入。");
            object? result=await Handle(action,msg.GetProperty("args"));
            RefreshTray();
            surface.CoreWebView2?.PostWebMessageAsJson(JsonSerializer.Serialize(new{id,result},Data.Json));
        }
        catch(Exception error)
        {
            var safe=error switch {
                JsonException=>"配置内容无法读取。",
                InvalidDataException or InvalidOperationException or IOException or Win32Exception or UnauthorizedAccessException=>error.Message,
                _=>"本次操作未完成，请检查设置后重试。"
            };
            surface.CoreWebView2?.PostWebMessageAsJson(JsonSerializer.Serialize(new{id,error=safe},Data.Json));
        }
        finally {gate.Release();}
#if DEBUG
        if(capture!=null && action=="ready")
        {
            if(Environment.GetEnvironmentVariable("CAKENET_TEST_SITE_WINDOW")=="1")
            {
                string summary;
                try{summary=await IntranetWindow.TestOffline(this)?"OK local site\nALL PASSED":"FAIL fixture";}
                catch(Exception ex){summary="FAIL "+ex.Message;}
                File.WriteAllText(Path.Combine(capture,"ui-result.txt"),summary);
                exiting=true;Close();return;
            }
            await Capture("desktop");
            using var r=new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("FlowRoute.UITests")!);
            await surface.CoreWebView2.ExecuteScriptAsync(r.ReadToEnd());
        }
        if(capture!=null && action=="done"){exiting=true;Close();}
#endif
    }
#if DEBUG
    private async Task Capture(string name)
    {
        if(capture==null||!Regex.IsMatch(name,@"^[a-z]+$")) return;
        await Task.Delay(270);
        using var file=File.Create(Path.Combine(capture,name+".png"));
        await surface.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,file);
    }
#endif
    private string? Pick(string label,string filter)
    {
        var dialog=new Microsoft.Win32.OpenFileDialog {Title=label,Filter=filter,CheckFileExists=true,Multiselect=false,AddExtension=false};
        return dialog.ShowDialog(this)==true?dialog.FileName:null;
    }
    private async Task<object?> Handle(string action,JsonElement a)
    {
#if DEBUG
        if(capture!=null)
        {
            if(action is "start" or "test-site" or "pick" or "copy-support")throw new InvalidOperationException("测试模式不允许此操作。");
            if(action=="test-isolation")
            {
                var offline=new PrivacyWindow(this,new("qa","测试","https://offline.invalid/","本地样例","测试"),false);
                try{await offline.OpenAsync(true);return true;}
                finally{if(offline.IsVisible)offline.Close();}
            }
            if(action=="test-site-window")return await IntranetWindow.TestOffline(this);
            if(action=="shot"){await Capture(a.GetProperty("name").GetString()!);return null;}
            if(action=="smaller"){Width=862;Height=607;return null;}
            if(action=="done"){
                File.WriteAllText(Path.Combine(capture,"ui-result.txt"),a.GetProperty("report").GetString());
                return null;
            }
        }
#endif
        string Str(string name)=>a.GetProperty(name).GetString()??"";
        if(action.StartsWith("mesh/",StringComparison.Ordinal))return await MeshAction(action[5..],a);
        if(action.StartsWith("library/"))return await LibraryAction(action[8..],a);
        switch(action)
        {
            case "ready": return null;
            case "set-icon":
                var nextIcon=Str("id");
                if(!UserOptions.IsIcon(nextIcon))throw new InvalidDataException("图标选项无效。");
                app.Options=(app.Options with{Icon=nextIcon}).Save();
                SetAppIcon(nextIcon);break;
            case "state": return app.State();
            case "support":
                var conflict=app.Active?null:TunnelPlan.Blocker(Networks.Snapshot());
                supportText=SupportSummary.Describe(app.Ready,app.Held,app.Settings.Active.Selective,app.SelectedPath!=null,
                    conflict!=null,app.Link.IsOpen,surface.CoreWebView2.Environment.BrowserVersionString);
                return new {report=supportText,hint=app.Held?"请先关闭代理，检查当前网络或更换节点。":
                    app.Ready?"这是本机状态，无法证明实际出口。可到「IP 纯净度」核对。":
                    conflict??(app.SelectedPath==null?"请先添加自己的节点并点「选用」。只用设备互联可跳过。":"启动时还会验证节点、路由和加密 DNS。")};
            case "copy-support":
                if(supportText==null||Str("report")!=supportText)throw new InvalidOperationException("请重新打开本机自检。");
                try{Clipboard.SetText(supportText);}
                catch(ExternalException){throw new InvalidOperationException("剪贴板正忙，请稍后重试。");}
                supportText=null;return true;
            case "preview-rule":return SplitPolicy.Preview(app.Settings.Active,Str("target"),Str("app"));
            case "status": return app.Status();
            case "save":
                var next=a.GetProperty("config").Deserialize<Config>(Data.Json)??throw new InvalidDataException("配置无效。");
                await app.Apply(next);break;
            case "pick":
                var path=Pick("选择应用","Windows 应用 (*.exe)|*.exe");
                return path==null?null:app.Picked(path);
            case "start":
                ClosePrivacy();if(!app.Settings.Active.Selective||!app.Settings.Active.Split!.LocalLink)CloseSites();await app.StartProtected();mesh?.Clear();break;
            case "stop":
                ClosePrivacy();wasReady=false;app.Stop();await app.RefreshLinkRoute();mesh?.Clear();break;
            case "dismiss":app.Dismiss();break;
            case "forget":
                if(app.Testing)throw new InvalidOperationException("请先完成或取消延迟测试。");
                app.ForgetNode(Str("id"));break;
            case "test-site":
                var site=PrivacySites.Get(Str("id"));
                bool active=app.Active;
                if(active&&!app.Ready)throw new InvalidOperationException("连接异常，请先恢复网络。");
                if(a.GetProperty("active").GetBoolean()!=app.Active)throw new InvalidOperationException("网络状态已变化，请重新确认。");
                if(a.TryGetProperty("external",out var external)&&external.GetBoolean())
                    Process.Start(new ProcessStartInfo(site.Url){UseShellExecute=true})?.Dispose();
                else
                {
                    ClosePrivacy();
                    if(active&&app.Settings.Active.Selective)site=site with{Hint="按需代理 · 此网站可能看到你的本地公网 IP。"};
                    var window=new PrivacyWindow(this,site,active,()=>active?app.Ready:!app.Active);
                    window.Closed+=(_,_)=>{if(privacy==window)privacy=null;};
                    privacy=window;
                    await window.OpenAsync();
                    if(app.Active&&!app.Ready)ClosePrivacy();
                }
                return null;
            default:throw new InvalidOperationException("未知操作。");
        }
        return app.State();
    }
}
