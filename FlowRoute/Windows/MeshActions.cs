using System.Windows;
namespace FlowRoute;

internal sealed partial class Desktop
{
    private MeshManager? mesh;
    private readonly Dictionary<string,IntranetWindow> siteWindows=[];
    private void CloseSites()
    {
        foreach(var window in siteWindows.Values.ToArray())window.Close();
        siteWindows.Clear();
    }
    private void SiteCheck(MeshSnapshot view)
    {
        foreach(var pair in siteWindows.ToArray())
            if(!app.Link.IsOpen||view.Connected&&!view.RemoteSites.Any(s=>s.Id==pair.Key&&s.Open))pair.Value.Close();
    }
    private async Task<MeshPage> Links()
    {
        var page=await Devices.Load();
        return page with {Running=capture!=null||app.Link.IsOpen,WasSaved=capture==null&&LinkProcess.Saved,
            SshUplink=capture==null&&page.State=="running"&&page.Ssh?.Active!=true?SshRoute.CurrentUplinkIssue():"",
            SavedSsh=capture==null?SshProfiles.View():null,Mac=app.Link.Mac};
    }
    private MeshManager Devices
    {
        get
        {
#if DEBUG
            if(capture!=null)return mesh??=new MeshManager(new PreviewMesh());
#endif
            return mesh??=new MeshManager(app.Link);
        }
    }
    private async Task<object?> MeshAction(string action,JsonElement args)
    {
        if(capture!=null&&action is not ("read" or "ping" or "clear"))throw new InvalidOperationException("预览中禁止网络操作。");
        if(action=="clear"){mesh?.Clear();return null;}
        void CheckMode()
        {
            if(action is "read" or "pause" or "forget" or "ssh-stop" or "mac-stop" or "orca-stop" or "web-stop" or "web-close" or "library-cancel")return;
            if(app.Opening||app.Held)throw new InvalidOperationException("请先等待网络保护恢复。");
            if(action is "prepare" or "card" or "pair" or "address" or "relay" or "ssh-save" or "ssh-forget" or "ssh-original" or "ssh-pin" or "ssh-lookup")return;
            if(!app.MayConnect)throw new InvalidOperationException("当前代理不允许设备直连。请使用「按需代理」并开启「设备直连」，或在关闭代理时使用。");
        }
        CheckMode();
        string Field(string name)=>args.TryGetProperty(name,out var value)&&value.ValueKind==JsonValueKind.String?(value.GetString()??"").Trim():"";
        string key=Field("key");
        if(key.Length>48)throw new InvalidOperationException("请刷新设备列表。");
        if(action!="read"&&action!="ping")await Task.Yield();
        if(action is "prepare" or "connect" or "pause" or "pair" or "card" or "address" or "relay" or "forget" or "web-stop" or "web-close" or "library-cancel")
            if(!Devices.Matches(key))throw new InvalidOperationException("设备页面已更新，请刷新后重试。");
        bool Confirm(string title,string text)=>MessageBox.Show(this,text,"CakeNet  ·  "+title,MessageBoxButton.OKCancel,
            MessageBoxImage.Warning,MessageBoxResult.Cancel)==MessageBoxResult.OK;
        async Task Connect()
        {
            if(app.Testing||app.Updating)throw new InvalidOperationException("请先完成或停止延迟测试和订阅更新。");
            if(!app.Link.IsOpen)await app.Link.Start();
            CheckMode();
            if(!app.MayConnect)return;
            if((await app.Link.Read()).Peers.Length==1)await app.Link.Connect(app.Active);
            if(!app.MayConnect){await app.Link.Close();throw new InvalidOperationException("网络正在切换，已暂停互联。");}
        }
        try
        {
            switch(action)
            {
                case "prepare":
                    if(!app.Link.IsOpen)await app.Link.Start();
                    return await Links();
                case "card":
                    Clipboard.SetDataObject(SshCommand.ForClipboard(await app.Link.Card()),true);
                    return true;
                case "pair":
                    if(!await app.Link.Pair(Field("code"),Field("address"),(finger,address)=>Confirm("核对 Mac 指纹",
                        "请对照 Mac 上的设备指纹\n\n"+finger+"\n\n直连使用 "+address+" 的 TCP 48531 端口。请通过可信渠道核对，配对不会自动共享网页或开启 SSH。")))return null;
                    if(app.MayConnect)await Connect();
                    return await Links();
                case "address":
                    await app.Link.ChangeAddress(Field("address"));
                    return await Links();
                case "relay":
                {
                    bool enable=args.GetProperty("enable").GetBoolean();
                    string code=Field("code");
                    if(enable?!Regex.IsMatch(code,@"\A(?:zrok2(?:\.exe)?\s+enable\s+)?[A-Za-z0-9._~-]{8,250}\z"):code!="")
                        throw new InvalidOperationException("请粘贴 zrok 账号令牌或 zrok2 enable 命令。");
                    if(app.Link.Connecting)throw new InvalidOperationException("请先断开设备互联，再更改中继。");
                    await app.Link.SetRelay(code,enable);
                    return await Links();
                }
                case "forget":
                    if(!Confirm("解除配对","会立即停止全部临时授权。下次使用需要重新核对 Mac 指纹。"))return null;
                    CloseSites();await app.Link.Unpair();return await Links();
                case "connect":
                    await Connect();return await Links();
                case "pause":
                    if(app.Link.Connecting&&!Confirm("断开设备互联","网页、Orca、SSH 和 Mac 会话都会停止。代理继续按原规则运行。"))return null;
                    CloseSites();await app.Link.Close();return await Links();
                case "library-send":
                {
                    var mac=await Devices.Verify(key);
                    var book=app.Library.Book;
                    if(mac.Platform!="macOS"||!mac.Online||app.Updating)throw new InvalidOperationException("请先完成订阅更新并连接已配对的 Mac。");
                    if(book.Items.Count+book.Groups.Count==0)throw new InvalidOperationException("请先添加节点或订阅。");
                    string overview=$"{book.Items.Count} 个节点 · {book.Groups.Count} 个分组 · {book.Groups.Count(g=>g.Url!="")} 个订阅";
                    if(!Confirm("发送节点与订阅到 Mac",
                        "请对照 Mac 的本机指纹\n"+MeshSnapshot.Finger(mac.DeviceId)+"\n\n"+overview+
                        "\n\n包含节点密码、订阅完整网址、代理链、收藏和别名。旧版 JSON 文件不传送。请确认这是你信任且获准使用这些凭据的 Mac。"+
                        "\n\n对方须在 2 分钟内确认。合并后会独立保存，撤销配对不会删除对方已收到的凭据。"))return null;
                    var verified=await Devices.Verify(key);
                    CheckMode();
                    if(verified!=mac||app.Updating||!ReferenceEquals(book,app.Library.Book))
                        throw new InvalidOperationException("节点库或设备已变化，请重新发送。");
                    await app.Link.SendLibrary(mac,book);
                    return await Links();
                }
                case "library-cancel":
                    await app.Link.CancelLibrary(Field("id"));
                    return await Links();
                case "web-start":
                {
                    var mac=await Devices.Verify(key);
                    var site=IntranetSite.Parse(Field("origin"));
                    string ip=Field("target");
                    if(ip==""&&SshRoute.IsHost(site.Host))ip=site.Host;
                    if(ip=="")
                    {
                        var paths=SshLanDns.Current();
                        if(paths.Length==0)throw new InvalidOperationException("没有可用的内网 DNS。可在下方填入管理员确认的内网地址。");
                        var session=app.Active?app.LookupSession():null;
                        if(!Confirm("只查询这个站点","将向本侧内网 DNS "+string.Join("、",paths.Select(p=>p.Target))+
                            " 查询 "+site.Host+"。管理员可能看到该域名，不会发送账户信息。确认前不会开启共享。"))return null;
                        CheckMode();
                        ip=await SshLanDns.ResolveSite(site.Host,session,paths,()=>app.Link.IsOpen&&app.MayConnect&&app.Active==(session!=null));
                    }
                    if(!site.Permits(ip))throw new InvalidDataException("请选择与网址一致的内网 IPv4。");
                    var path=SshRoute.Capture(ip);
                    if(!Confirm("共享一个内网站点",site.Origin+"\n内网地址  "+ip+"\n\n只允许已配对的 Mac 访问此网站的所有路径，最长 8 小时。网站将看到这台 Windows 的地址。请确认有权共享。"+
                        (site.Scheme=="http"?"\n\n本机与网站之间是明文 HTTP，请勿提交敏感信息。":"")))return null;
                    mac=await Devices.Verify(key);
                    CheckMode();
                    await app.Link.ShareWeb(mac,site,path);
                    return await Links();
                }
                case "web-stop":
                    await app.Link.StopWeb(Field("id"));return await Links();
                case "web-open":
                {
                    string id=Field("id");
                    var mac=await Devices.Verify(key);
                    if(siteWindows.TryGetValue(id,out var existing)){existing.Activate();return await Links();}
                    var choice=(await app.Link.Read()).RemoteSites.SingleOrDefault(s=>s.Id==id&&!s.Open&&s.Origin==Field("origin"))
                        ??throw new InvalidOperationException("共享网站有变化，请刷新。");
                    if(!Confirm("在独立窗口打开",choice.Origin+"\n\n请核对网站地址和证书。只允许本次独立窗口访问该站点。关闭窗口会停止本机入口。"+
                        (choice.Origin.StartsWith("http://",StringComparison.Ordinal)?"\n\n这是明文 HTTP 站点，请勿提交敏感信息。":"")))return null;
                    mac=await Devices.Verify(key);
                    CheckMode();
                    var (site,port)=await app.Link.OpenWeb(mac,choice);
                    var window=new IntranetWindow(this,site,port,()=>app.MayConnect&&app.Link.Connected);
                    siteWindows.Add(id,window);
                    window.Closed+=async(_,_)=>{
                        if(siteWindows.Remove(id)&&!exiting)try{await app.Link.CloseWeb(id);}catch{}
                    };
                    await window.Open((pid,birth)=>app.Link.BindWeb(mac,choice.Id,pid,birth));
                    return await Links();
                }
                case "web-close":
                    if(siteWindows.TryGetValue(Field("id"),out var opened))opened.Close();
                    else await app.Link.CloseWeb(Field("id"));
                    return await Links();
                case "read":return await Links();
                case "ssh-save":case "ssh-lookup":case "ssh-pin":case "ssh-original":case "ssh-forget":
                    await Task.Yield();
                    return await ProfileAction(action,args,key,CheckMode);
                case "mac-start":
                {
                    if(app.Link.UsingMac)throw new InvalidOperationException("请先停止当前 Mac 会话。");
                    var selectedMac=await Devices.Verify(key);
                    if(selectedMac.Platform!="macOS")throw new InvalidOperationException("请选择一台在线 Mac。");
                    string login=(args.GetProperty("user").GetString()??"").Trim();
                    var request=new MacRequest(login).Checked();
                    var details="在系统终端中登录这台 Mac。登录后可以使用该账户的终端权限。";
                    if(!Confirm("连接 Mac","以 "+login+" 连接 "+selectedMac.Name+"（"+selectedMac.Address+"）吗？\n\n"+details+
                        "\n\n请确认已获授权，并在系统终端核对主机指纹。只在终端输入密码。关闭终端或停止会话即断开，最长 8 小时。"))return null;
                    selectedMac=await Devices.Verify(key);
                    CheckMode();
                    await app.Link.StartMac(selectedMac,request);
                    return await Links();
                }
                case "mac-stop":
                    await app.Link.StopMac();
                    return await Links();
                case "ssh-start":
                {
                    if(app.Link.SharingSsh)throw new InvalidOperationException("请先停止现有的 SSH 通道。");
                    var mac=await Devices.Verify(key);
                    if(mac.Platform!="macOS")throw new InvalidOperationException("请先选择已配对且在线的 Mac。");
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
                        "请在 Mac 的 CakeNet 打开 SSH 入口。Windows 通过当前内网直连这台服务器。服务器会看到这台 Windows 的内网地址。\n\n"+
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
                    if(mac.Platform!="macOS")throw new InvalidOperationException("请选择已配对且在线的 Mac。");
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
                case "ping":return await Devices.Test(key);
                default:throw new InvalidOperationException("未知的设备操作。");
            }
        }
        catch(InvalidOperationException){throw;}
        catch(InvalidDataException){throw;}
        catch{throw new InvalidOperationException("操作未完成，请刷新设备状态后重试。");}
    }
#if DEBUG
    private sealed class PreviewMesh:IMeshClient
    {
        public Task<MeshSnapshot> Read()=>Task.FromResult(new MeshSnapshot("running",
            new(new string('a',64),"这台电脑","Windows","FA8292 541AB9 7C213D 8C5192",true),
            [new(new string('b',64),"我的 Mac","macOS","974003 C7F533 DAC671 500DE1",true)]){
            Endpoint="192.168.1.48",Latency=18,Connecting=true,CanMac=true,
            LocalSites=[new("WINDOWSFIXTURE","https://wiki.office.test")],
            RemoteSites=[new("MACFIXTURE","https://project.office.test")]});
        public Task<MeshPing> Ping(string ip)=>Task.FromResult(new MeshPing("direct",18));
    }
#endif
}
