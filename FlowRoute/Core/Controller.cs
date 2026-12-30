namespace FlowRoute;
internal sealed partial class Controller : IDisposable
{
    private readonly ConfigStore store=new();
    private readonly List<KnownApp> apps=Apps.Discover();
    internal Config Settings { get; private set; }
    internal EnginePrefs Preferences { get; private set; }
    internal UserOptions Options {get;set;}=UserOptions.Open();
    internal NativeLink Link {get;}=new();
    private Tunnel? device;
    private string notice="";
    internal event Action? ProtectionChanged;
    private void NotifyChange(bool lostSupervisor)
    {
        // Watch runs on the pipe reader, even if the UI is busy.
        // Only a supervisor failure needs this. A held session still blocks traffic,
        // and a deliberate switch-off unsubscribes before closing the pipe.
        Link.RevokeMac();Link.RevokeSsh("protection");
        Link.Interrupt();
        ProtectionChanged?.Invoke();
    }
    internal bool Active=>device!=null;
    internal Tunnel LookupSession()
    {
        if(!MayConnect||device==null)
            throw new InvalidOperationException("需要开启「按需代理」和「设备直连」才可在代理期间查询内网。");
        return device;
    }
    internal Task ShareSsh(MeshPeer peer,SshRoute path,string user,bool alias,SshProfile? profile)
    {
        if(!MayConnect)throw new InvalidOperationException("请等待设备直连恢复。");
        return Link.StartSsh(peer,path,user,alias,device,profile);
    }
    internal bool Updating=>cancelFeeds!=null;
    internal bool Device=>Active;
    internal bool MayConnect=>!Opening&&(!Active||Ready&&device!.DeviceDirect);
    internal Task RefreshLinkRoute()=>Task.CompletedTask;
    internal bool Ready=>device is {Alive:true,Held:false};
    internal bool Held=>device?.Held==true;
    internal bool Opening {get; private set;}
    internal NodePath? SelectedPath
    {
        get
        {
            var path=library.Targets.FirstOrDefault(n=>n.Id==Preferences.Source)?.Path;
            return path!=null&&TunnelPlan.Unsupported(path)==null?path:null;
        }
    }
    internal Controller()
    {
        Preferences=EnginePrefs.Load();
        // Only a unique match in the encrypted catalog may be used by the elevated service.
        // Never forward arbitrary JSON from an external program or a legacy snapshot.
        if(Preferences.Source=="current"&&library.Book.Items.Count>0&&File.Exists(Preferences.FilePath))
        {
            try
            {
                var matches=library.Locate(Preferences.ReadSource());
                if(matches.Length==1)Preferences=Preferences with{Source=matches[0],Mode="internal"};
            }
            catch{ }
        }
        Settings=store.Load(apps,10808);
        notice=store.Warning??"";
        foreach(var rule in Settings.Scenes.SelectMany(s=>s.Rules.Concat(s.Split?.Rules??[])).Where(r=>r.Kind=="app").Take(100))
            if(!apps.Any(a=>string.Equals(a.Path,rule.Value,StringComparison.OrdinalIgnoreCase)))
                apps.Add(Apps.Describe(rule.Value,rule.Label));
    }
    internal KnownApp Picked(string file)
    {
        var known=apps.FirstOrDefault(a=>string.Equals(a.Path,file,StringComparison.OrdinalIgnoreCase));
        if(known!=null) return known;
        var app=Apps.Describe(file);
        apps.Add(app);
        return app;
    }
    private void Ports(Config cfg,int internalPort)
    {
        if(internalPort is <1024 or >65535 || internalPort==cfg.Port||internalPort==cfg.V2Port||cfg.Proxies.Any(p=>p.Port==internalPort))
            throw new InvalidDataException("内置端口必须在 1024–65535 之间，与其他端口不同。");
        if(Active && (cfg.Port!=Settings.Port||cfg.V2Port!=Settings.V2Port||internalPort!=Preferences.InternalPort))
            throw new InvalidOperationException("更换监听端口前请先关闭代理。");
    }
    internal void SavePreferences(EnginePrefs prefs,Config config)
    {
        if(Active) throw new InvalidOperationException("请先关闭代理后再修改内核。");
        if(prefs.Mode is not ("auto" or "internal" or "external")||
            (prefs.Source!="current"&&!prefs.Nodes.Any(n=>n.Id==prefs.Source)&&!library.Book.Items.Any(n=>n.Id==prefs.Source)))
            throw new InvalidDataException("内核选项无效。");
        config=config.Validate();
        Ports(config,prefs.InternalPort);
        prefs.Save();
        if(config.V2Port!=Settings.V2Port) store.Save(config,Settings);
        Preferences=prefs;Settings=config;
    }
    internal async Task StoreNode(string? fromFile,string name)
    {
        name=name.Trim();
        if(Active || name.Length is 0 or >48 || name.Any(char.IsControl) || Preferences.Nodes.Count>=32 ||
            Preferences.Nodes.Any(n=>n.Name.Equals(name,StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("请先关闭代理，填写不同的名称。最多保存 32 个节点。");
        var source=fromFile??Preferences.FilePath;
        if(!File.Exists(source)) throw new FileNotFoundException("未找到配置文件，请先关联 v2rayN。");
        var bytes=Profiles.ReadChain(source);
        await Engine.Check(bytes,Preferences.InternalPort);
        var node=new NodeInfo(Data.Id(),name,Profiles.Summary(bytes));
        Profiles.Encrypt(node.Id,bytes);
        try { SavePreferences(Preferences with {Source=node.Id,Mode="internal",Nodes=[..Preferences.Nodes,node]},Settings); }
        catch { Profiles.Forget(node.Id);throw; }
    }
    internal void ForgetNode(string id)
    {
        if(!Preferences.Nodes.Any(n=>n.Id==id)) throw new InvalidOperationException("该节点已不存在。");
        SavePreferences(Preferences with {Source=Preferences.Source==id?"current":Preferences.Source,
            Nodes=Preferences.Nodes.Where(n=>n.Id!=id).ToList()},Settings);
        Profiles.Forget(id);
    }
    internal async Task StartProtected()
    {
        if(Testing)throw new InvalidOperationException("请先完成或取消延迟测试。");
        if(cancelFeeds!=null)throw new InvalidOperationException("订阅更新完成后再开启代理。");
        if(Active||Opening)throw new InvalidOperationException("代理已经开启或正在连接。");
        var path=SelectedPath??throw new InvalidOperationException("请先在节点页选用一个已导入的节点。");
        var snapshot=Networks.Snapshot();
        if(TunnelPlan.Blocker(snapshot) is string reason)throw new InvalidOperationException(reason);
        TunnelPlan.CheckBase(snapshot);
        Opening=true;
        try
        {
            var endpoint=await ProtectedDns.Pin((path.Previous??path.Main).Checked().Host);
            var plan=TunnelPlan.ForScene(path,endpoint,Settings.Active);
            await Engine.CheckConfig(plan.Build(snapshot));
            if(shuttingDown)throw new OperationCanceledException();
            var session=new Tunnel();
            if(!plan.Selective||!plan.LocalLink)
            {
                if(Link.IsOpen)await Link.Close();
            }
            Link.Broker?.Switching();
            Link.Direct.Switching();
            await session.Open(plan);
            device=session;
            device.Changed+=NotifyChange;
            runningBytes=library.Resolve(Preferences.Source);
            notice="";
            if(Ready)
            {
                if(Link.Broker is {Active:true} broker)await broker.Attach(session);
                if(plan.LocalLink&&plan.Selective)await Link.Direct.Attach(session);
            }
            else Link.Interrupt();
        }
        catch{Stop();throw;}
        finally{Opening=false;}
    }
    internal void Stop()
    {
        if(Active)cancelFeeds?.Cancel();
        if(device!=null)
        {
            Link.Broker?.Switching();
            Link.Direct.Switching();
            device.Changed-=NotifyChange;
            device.Dispose();
            if(device.CleanupPending){Link.RevokeSsh("protection");notice="网络保护进程仍在退出，暂时无法确认网络已恢复。请稍候并重新检查。";}
            device=null;
        }
        Link.Broker?.Direct();Link.Direct.Direct();
        runningBytes=null;
    }
    internal Task Apply(Config next)
    {
        if(Active||Opening)throw new InvalidOperationException("请先关闭代理，再更改规则。");
        next=next.Validate();
        store.Save(next,Settings);
        Settings=next;
        return Task.CompletedTask;
    }
    internal void Poll()
    {
        if(device!=null&&!device.Alive)
        {
            Link.Interrupt();
            Stop();
            notice="保护进程意外退出，已请求断开内置互联。Windows 可能已恢复默认网络，请暂停敏感操作并重新开启。";
        }
        if(Held)cancelFeeds?.Cancel();
        PollFeeds();
    }
    internal object Status()
    {
        Poll();
        return new{active=Active,device=Active,ready=Ready,embeddedActive=Link.IsOpen,linkConnected=Link.Connected,linkConnecting=Link.Connecting,sharingSites=Link.SharingSites,orca=Link.Orca,ssh=Link.Ssh,mac=Link.Mac,held=Held,issue=device?.Message??"",
            feeds=FeedStatus(),pendingNode=NodePending(),notice};
    }
    internal object State()
    {
        var status=Status();
        var view=Networks.Snapshot();
        var p=Preferences;
        string? conflict=Active?null:TunnelPlan.Blocker(view);
        return new {version=SupportSummary.Version,config=Settings,apps,status,splitGroups=SplitCatalog.Groups,deviceBlock=conflict,hasNode=SelectedPath!=null,
            brand=Options.Icon,embeddedActive=Link.IsOpen,meshActive=Link.IsOpen||view.Adapters.Any(MeshSnapshot.IsInterface),
            installedMesh=false,
            otherVpn=!Active&&view.Adapters.Any(n=>n.Online&&n.Kind=="vpn"),
            sites=PrivacySites.List,
            library=library.View(File.Exists(V2Database.FromConfig(p.FilePath))),
            engine=new{p.Source,p.Nodes,linked=File.Exists(p.FilePath),version=Engine.Version}};
    }
    internal void Dismiss()=>notice="";
    public void Dispose(){shuttingDown=true;Link.Dispose();cancelFeeds?.Cancel();latency?.Dispose();Stop();}
}
