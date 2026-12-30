using System.Windows;
namespace FlowRoute;

internal sealed partial class Desktop
{
    private MeshManager? mesh;
    private bool? chosenLink,managerBuiltIn;
    private bool Installed=>capture!=null||File.Exists(OfficialTailscale.Binary());
    private bool CanUseInstalled=>Installed&&(!app.Active||app.InstalledProfile!=null);
    private bool BuiltIn=>app.Link.IsOpen||!CanUseInstalled||(chosenLink??=(capture!=null?app.Options.Mesh!="installed":
        app.Options.Embedded(Installed,Networks.Adapters().Any(MeshSnapshot.IsInterface))));
    private async Task<MeshPage> Links()
    {
        var page=await Devices.Load();
        return page with {Embedded=BuiltIn,Installed=CanUseInstalled,Running=BuiltIn&&(capture!=null||app.Link.IsOpen),
            WasSaved=BuiltIn&&capture==null&&LinkProcess.Saved,CanReceive=BuiltIn&&(capture!=null||page.CanReceive),
            SavedSsh=BuiltIn&&capture==null?SshProfiles.View():null};
    }
    private MeshManager Devices
    {
        get
        {
            if(managerBuiltIn!=BuiltIn){mesh?.Clear();mesh=null;managerBuiltIn=BuiltIn;}
#if DEBUG
            if(capture!=null)return mesh??=new MeshManager(new PreviewMesh(),(_,_)=>true);
#endif
            return mesh??=BuiltIn
                ?new MeshManager(app.Link,(local,peer)=>app.Link.IsOpen&&MeshSnapshot.IsAddress(local)&&MeshSnapshot.IsAddress(peer)&&local!=peer)
                :new MeshManager(new LocalTailscale(),app.InstalledRoute);
        }
    }
    private async Task<object?> MeshAction(string action,JsonElement args)
    {
        if(capture!=null&&action is not ("read" or "ping" or "clear" or "source"))
            throw new InvalidOperationException("预览中禁止网络操作。");
        if(action=="clear"){mesh?.Clear();return null;}
        void CheckMode()
        {
            if(!ProtectedMesh.CanOperate(action,app.Opening,app.Active,app.Ready,BuiltIn,CanUseInstalled))
                throw new InvalidOperationException(app.Held?"代理保护已暂停外联。仍可停止通道和断开内置互联。":
                    "网络正在切换或这条路径未获验证。请刷新，或使用内置 Tailscale。");
        }
        CheckMode();
        string key=args.TryGetProperty("key",out var value)?value.GetString()??"":"";
        if(key.Length>48)throw new InvalidOperationException("请刷新设备列表。");
        // Run native modal dialogs after the WebView2 message callback has returned.
        if(action is "connect" or "pause" or "send" or "rdp" or "receive" or "inbox" or "logout" or "orca-start" or "ssh-start")await Task.Yield();
        if(action is "connect" or "pause" or "source" or "auth" or "receive" or "reject" or "inbox" or "logout")
            if(!Devices.Matches(key))throw new InvalidOperationException("设备页面已更新，请刷新后重试。");
        if(action is "auth" or "receive" or "reject" or "inbox" or "logout" or "orca-start" or "orca-stop" or "orca-address" or "ssh-start" or "ssh-stop" or "ssh-command")
            if(!BuiltIn||!app.Link.IsOpen)throw new InvalidOperationException("请先连接内置 Tailscale。");
        bool Confirm(string title,string text)=>MessageBox.Show(this,text,"CakeNet  ·  "+title,MessageBoxButton.OKCancel,
            MessageBoxImage.Warning,MessageBoxResult.Cancel)==MessageBoxResult.OK;
        try
        {
            switch(action)
            {
                case "read":return await Links();
                case "ssh-save":case "ssh-lookup":case "ssh-pin":case "ssh-original":case "ssh-forget":
                    await Task.Yield();
                    return await ProfileAction(action,args,key,CheckMode);
                case "ssh-start":
                {
                    if(app.Link.SharingSsh)throw new InvalidOperationException("请先停止现有的 SSH 通道。");
                    var mac=await Devices.Verify(key);
                    if(mac.Platform!="macOS")throw new InvalidOperationException("请先选择同一账户下在线的 Mac。");
                    bool forward=args.TryGetProperty("forward",out var f)&&f.ValueKind==JsonValueKind.True;
                    string? id=args.TryGetProperty("profile",out var stored)?stored.GetString():null;
                    var saved=id==null?null:SshProfiles.Get(id).ForSession(forward);
                    if(forward&&saved?.Forwards!=true)throw new InvalidDataException("此命令没有可选的转发设置。");
                    string target=saved?.Address??SshRoute.Check((args.GetProperty("target").GetString()??"").Trim());
                    bool alias=saved==null&&args.TryGetProperty("alias",out var kind)&&kind.ValueKind==JsonValueKind.True;
                    string login=saved?.Login??SshCommand.Profile((args.GetProperty("login").GetString()??"").Trim(),alias);
                    string server=saved==null||saved.Host==target?target:saved.Host+"（"+target+"）";
                    var path=SshRoute.Capture(target);
                    if(!Confirm("临时允许内网 SSH",
                        "仅允许 "+mac.Name+"（"+mac.Address+"）经此电脑连接 "+server+":22 吗？\n\n"+
                        "Mac 使用 CakeNet 专用端口 2222。Windows 会通过当前内网直连这台服务器，即使已开启全部代理。服务器会看到这台 Windows 的内网地址。\n\n"+
                        "请确认已获网络和服务器所有者授权。Mac 仍需自行验证主机并登录。最长 8 小时，可从托盘随时停止。"+ForwardNotice(saved)))return null;
                    mac=await Devices.Verify(key);
                    CheckMode();
                    if(!path.Current())throw new InvalidOperationException("内网路径已变化，请重新确认。");
                    if(id!=null&&SshProfiles.Get(id).ForSession(forward)!=saved)throw new InvalidOperationException("SSH 命令已变化。");
                    await app.ShareSsh(mac,path,login,alias,saved);
                    return await Links();
                }
                case "ssh-stop":
                    await app.Link.StopSsh();
                    return await Links();
                case "ssh-command":
                {
                    var mac=await Devices.Verify(key);
                    CheckMode();
                    Clipboard.SetDataObject(SshCommand.ForClipboard(app.Link.MacCommand(mac)),true);
                    return true;
                }
                case "orca-start":
                {
                    bool share=args.TryGetProperty("share",out var enabled)&&enabled.ValueKind==JsonValueKind.True;
                    var mac=await Devices.Verify(key);
                    if(mac.Platform!="macOS")throw new InvalidOperationException("请选择同一账户下在线的 Mac。");
                    if(app.Link.Orca?.Active==true)throw new InvalidOperationException("请先停止当前 Orca 通道。");
                    if(share)
                    {
                        if(!Confirm("允许 Mac 连接本机 Orca",
                            "允许 "+mac.Name+"（"+mac.Address+"）通过 CakeNet 连接本机的 Orca？\n\n"+
                            "在 Orca 完成配对后，Mac 可以操作本机项目、终端和任务。Orca 自己的分享功能也可能向局域网开放监听。请仅在可信网络使用，不要对公网开放。\n\n"+
                            "停止通道不会撤销 Orca 授权。要收回权限，请在 Orca 的 Manage 中撤销链接。"))return null;
                        mac=await Devices.Verify(key);
                    }
                    CheckMode();
                    await app.Link.StartOrca(mac,share);
                    return await Links();
                }
                case "orca-stop":
                    if(!Devices.Matches(key))throw new InvalidOperationException("页面已更新，请刷新后再停止。");
                    await app.Link.StopOrca();
                    return await Links();
                case "orca-address":
                {
                    var mac=await Devices.Verify(key);
                    bool local=args.GetProperty("side").GetString() switch{
                        "windows"=>true,"mac"=>false,_=>throw new InvalidOperationException("请选择配对方向。")};
                    Clipboard.SetText(app.Link.PairingAddress(mac,local));
                    return true;
                }
                case "source":
                    if(app.Link.IsOpen)throw new InvalidOperationException("请先断开内置互联。");
                    if(BuiltIn&&!CanUseInstalled)throw new InvalidOperationException("没有检测到已安装的客户端。");
                    bool next=!BuiltIn;
                    app.Options=(app.Options with {Mesh=next?"embedded":"installed"}).Save();
                    mesh?.Clear();mesh=null;chosenLink=next;
                    return await Links();
                case "auth":
                    var url=await app.Link.SignIn();
                    try{Process.Start(new ProcessStartInfo(url){UseShellExecute=true})?.Dispose();}
                    catch{throw new InvalidOperationException("未能打开默认浏览器。请刷新后再次登录。");}
                    return true;
                case "receive":
                case "reject":
                    if(action=="receive"&&!Confirm("允许接收 10 分钟","允许同一 Tailscale 账户下的个人设备发送文件给 CakeNet。文件会暂存在本机收件箱，不会自动打开。仅在信任这些设备时允许。"))return null;
                    await app.Link.Receive(action=="receive");
                    return await Links();
                case "inbox":
                    var files=await app.Link.Inbox();
                    if(files.Length>0)new InboxWindow(this,app.Link,files).ShowDialog();
                    return await Links();
                case "logout":
                    if(!Confirm("退出内置账户","请先保存收件箱中的文件。退出会结束内置连接，下次需要重新登录。已安装客户端不受影响。"))return null;
                    await app.Link.Logout();
                    return await Links();
                case "ping":return await Devices.Test(key);
                case "copy":
                    Clipboard.SetText(await Devices.CopyAddress(key));return true;
                case "connect":
                case "pause":
                    if(action=="connect"&&(app.Testing||app.Updating))throw new InvalidOperationException("请先完成或停止延迟测试和订阅更新。");
                    bool connect=action=="connect";
                    if(BuiltIn)
                    {
                        if(connect)
                        {
                            if(app.Link.IsOpen)throw new InvalidOperationException("内置互联正在运行。请刷新。");
                            if(!Confirm("连接内置 Tailscale","CakeNet 将以独立设备身份连接 Tailscale。首次使用请在浏览器登录。身份保存在当前 Windows 账户下，接收文件默认关闭。不会替你断开已安装的客户端。"))return null;
                            CheckMode();
                            await app.Link.Toggle(true);
                            if(app.Active&&!app.Ready)
                            {
                                await app.Link.Close();
                                throw new InvalidOperationException("代理状态已变化，已暂停互联。请检查网络后重试。");
                            }
                        }
                        else
                        {
                            if(!app.Link.IsOpen)return await Links();
                            if(!Confirm("断开内置互联","这会结束 CakeNet 的设备连接、内网 SSH、Orca 通道和文件传输。下次可使用保存的身份连接，已安装客户端不受影响。"))return null;
                            await app.Link.Close();
                        }
                        return await Links();
                    }
                    if(!Confirm(connect?"连接设备网络":"断开本机互联",connect?
                        "按 Tailscale 已保存的设置连接。原有的访问权限、DNS、子网路由或出口节点设置可能恢复。只连接你信任的网络。":
                        "这会断开本机的全部 Tailscale 连接，包括远程桌面和文件传输。若你正在远程操作本机，可能失去连接。不会注销账户。"))
                        return null;
                    ClosePrivacy();
                    await Devices.Change(key,connect);
                    return await Links();
                case "send":
                    var peer=await Devices.Verify(key,true);
                    var dialog=new Microsoft.Win32.OpenFileDialog{Title="选择发给这台设备的一个文件",CheckFileExists=true,
                        Multiselect=false,AddExtension=false,AddToRecent=false,DereferenceLinks=false,Filter="本地文件|*.*"};
                    if(dialog.ShowDialog(this)!=true)return false;
                    FileStream source;
                    try{source=MeshFiles.LocalFile(dialog.FileName);}
                    catch(InvalidDataException){throw;}
                    catch{throw new InvalidOperationException("无法读取所选文件，请选择本地可读的普通文件。");}
                    using(source)
                    {
                        CheckMode();
                        var transfer=new SendWindow(this,Devices,key,peer,source,BuiltIn);
                        transfer.ShowDialog();
                        return transfer.Sent;
                    }
                case "rdp":
                    var pc=await Devices.Verify(key);
                    if(pc.Platform!="Windows")throw new InvalidOperationException("此操作适用于 Windows 电脑。");
                    if(!Confirm("打开远程桌面","连接 "+pc.Name+"  ·  "+pc.Address+" ？\n请核对设备和证书。凭据只在 Windows 中输入。对方需已允许远程桌面。"+
                        (BuiltIn?"\n通过一次性本机端口连接，可能替换已有的内置远程桌面会话。若无法确认对方身份，请取消。":"")))return false;
                    pc=await Devices.Verify(key);
                    CheckMode();
                    if(BuiltIn)await app.Link.RemoteDesktop(pc);else Process.Start(DesktopCommand(pc))?.Dispose();
                    return true;
                case "client":
                    if(BuiltIn)throw new InvalidOperationException("当前使用内置版。");
                    using(await Task.Run(()=>OfficialTailscale.Start([],true))){}
                    return true;
                case "install":
                    Process.Start(new ProcessStartInfo("https://tailscale.com/download/windows"){UseShellExecute=true})?.Dispose();
                    return true;
                case "instructions":
                    Process.Start(new ProcessStartInfo("https://tailscale.com/docs/how-to/connect-to-devices"){UseShellExecute=true})?.Dispose();
                    return true;
                default:throw new InvalidOperationException("未知的设备操作。");
            }
        }
        catch(InvalidOperationException){throw;}
        catch(InvalidDataException){throw;}
        catch{throw new InvalidOperationException("操作未完成，请刷新设备状态后重试。");}
    }
    internal static ProcessStartInfo DesktopCommand(MeshPeer target)
    {
        if(target.Platform!="Windows"||!target.Online)throw new InvalidDataException("需要在线的 Windows 设备。");
        var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"mstsc.exe")){
            UseShellExecute=false,WorkingDirectory=Environment.SystemDirectory};
        info.ArgumentList.Add("/v:"+MeshSnapshot.Address(target.Address));
        info.ArgumentList.Add("/prompt");info.ArgumentList.Add("/public");
        return info;
    }
#if DEBUG
    private async Task<bool> PreviewTransfer()
    {
        if(capture==null)return false;
        var fake=new PreviewMesh();
        var service=new MeshManager(fake,(_,_)=>true);
        var items=await service.Load();
        var selection=items.Items.Single(n=>n.Platform=="macOS");
        var peer=await service.Verify(selection.Key,true);
        string path=Data.FileName("旅行清单.txt");
        File.WriteAllText(path,"synthesized local preview data");
        using var file=MeshFiles.LocalFile(path);
        var canceled=new SendWindow(this,service,selection.Key,peer,file);
        if(!canceled.SavePreview(Path.Combine(capture,"transfer.png")))return false;
        canceled.PreviewClick(false);
        if(canceled.Sent||fake.MockSends!=0||file.Position!=0)return false;
        var accepted=new SendWindow(this,service,selection.Key,peer,file);
        accepted.PreviewClick(true);
        return accepted.Sent&&fake.MockSends==1&&file.Position==file.Length;
    }
    private sealed class PreviewMesh:IMeshClient
    {
        internal int MockSends;
        public Task<MeshSnapshot> Read()=>Task.FromResult(new MeshSnapshot("running",71,
            new("this","我的电脑","Windows","100.91.28.12",true,false),
            [new("mac","工作室 Mac","macOS","100.101.34.52",true,true),
             new("office","办公电脑","Windows","100.110.18.93",true,true),
             new("away","旅行笔记本","Windows","100.77.31.28",false,false)]));
        public Task<MeshPing> Ping(string ip)=>Task.FromResult(new MeshPing("direct",28));
        public Task Toggle(bool connect)=>throw new NotSupportedException();
        public Task Send(string ip,string name,Stream source,IProgress<long> progress,CancellationToken token)
        {
            if(ip!="100.101.34.52"||name!="旅行清单.txt")throw new NotSupportedException();
            MockSends++;source.CopyTo(Stream.Null);
            return Task.CompletedTask;
        }
    }
#endif
}
