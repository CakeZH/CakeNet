using FlowRoute;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
internal static partial class Checks
{
    // Opt-in readback of signed local software. Only counts and booleans leave this method.
    static async Task ReadLocalMesh()
    {
        foreach(bool tray in new[]{false,true})
        {
            using var f=File.Open(OfficialTailscale.Binary(tray),FileMode.Open,FileAccess.Read,FileShare.Read);
            Assert(OfficialTailscale.Valid(f),tray?"trusted Tailscale tray publisher and filename":"trusted Tailscale CLI publisher and filename");
        }
        var client=new LocalTailscale();
        var current=await client.Read();
        Console.WriteLine($"Local view: state={current.State}, connected={current.Connected}, visible={current.Peers.Length}, available={current.Peers.Count(p=>p.Online)}");
        var page=await new MeshManager(client,MeshSnapshot.HasRoute).Load();
        Console.WriteLine($"Projection: connected={page.Self?.Online==true}, matched routes={page.Items.Count(p=>p.Routed)}, Taildrop eligible={page.Items.Count(p=>p.CanSend)}, exit selected={page.UsesExit}");
        var net=Networks.Snapshot();
        Console.WriteLine($"Interface present={net.Adapters.Any(MeshSnapshot.IsInterface)}, verified adapter={net.Adapters.Any(ProtectedMesh.Identified)}, mesh blocker={ProtectedMesh.Conflict(net.Adapters,net.Routes)!=null}, combined blocker={TunnelPlan.Blocker(net)!=null}");
        var withoutOtherProxy=net with {V2Running=false,Proxy="未启用",AutoConfig=false};
        Console.WriteLine($"Dry run without competing manual proxy: eligible={TunnelPlan.Blocker(withoutOtherProxy)==null}");
        Assert(page.State==current.State&&page.Items.Length==current.Peers.Length,"project only approved devices");
        Assert(page.State!="unavailable"&&page.State!="untrusted","local status without pings or network changes");
    }
    sealed class DemoTail(MeshSnapshot initial):IMeshClient
    {
        public MeshSnapshot Value=initial;
        public int Pings,Uploads,Connects,Disconnects;
        public string Destination="";
        public long Sent;
        public Task<MeshSnapshot> Read()=>Task.FromResult(Value);
        public Task Toggle(bool on){if(on)Connects++;else Disconnects++;return Task.CompletedTask;}
        public Task<MeshPing> Ping(string ip){Pings++;Destination=ip;return Task.FromResult(new MeshPing("direct",17));}
        public async Task Send(string ip,string name,Stream payload,IProgress<long> progress,CancellationToken token)
        {
            Uploads++;Destination=ip;using var target=new MemoryStream();
            await payload.CopyToAsync(target,token);Sent=target.Length;
        }
    }

    static async Task MeshTests()
    {
        const string local="100.91.23.5",machine="100.92.45.6",secret="identity-not-for-webview";
        static JsonObject Node(string key,string name,string ip,long user=6501,string os="windows")=>new(){
            ["ID"]=key,["NodeID"]=127,["PublicKey"]=secret,["HostName"]=name,["DNSName"]=secret+".invalid.",
            ["OS"]=os,["UserID"]=user,["TailscaleIPs"]=new JsonArray(ip,"fd7a:115c:a1e0::1"),["Online"]=true,
            ["Relay"]=secret,["CurAddr"]=secret,["InNetworkMap"]=true,["TaildropTarget"]=1,["NoFileSharingReason"]=""
        };
        var own=Node("privateid-self","My PC",local);
        var mac=Node("privateid-target","My Mac",machine,6501,"macOS");
        var offline=Node("inactive","Offline","100.88.0.55");offline["Online"]=false;
        var second=Node("second","<device>&\u202E\r\n","100.88.0.17");second["TaildropTarget"]=7;
        var external=Node("other",secret,"100.91.23.9",456);
        var shared=Node("shared",secret,"100.91.23.10");shared["AltSharerUserID"]=3;
        var stale=Node("stale",secret,"100.91.23.11");stale["InNetworkMap"]=false;
        var service=Node("service",secret,"100.91.23.12");service["Tags"]=new JsonArray("tag:work");
        var lan=Node("lan",secret,"192.168.1.25");
        var publicPeer=Node("public",secret,"203.0.113.92");
        var root=new JsonObject{["BackendState"]="Running",["Self"]=own,
            ["Peer"]=new JsonObject{[secret]=mac,["second"]=second,["offline"]=offline,["other"]=external,
                ["share"]=shared,["stale"]=stale,["service"]=service,["lan"]=lan,["public"]=publicPeer},
            ["AuthURL"]="https://example.invalid/"+secret,["User"]=secret,["Health"]=new JsonArray(secret)};
        MeshSnapshot Parse()=>MeshSnapshot.Parse(Encoding.UTF8.GetBytes(root.ToJsonString()));
        var raw=Encoding.UTF8.GetBytes(root.ToJsonString());
        var snapshot=MeshSnapshot.Parse(raw);
        Assert(raw.All(b=>b==0),"discard raw CLI status buffer after projection");
        Assert(snapshot.Connected&&snapshot.Peers.Length==3&&snapshot.Warning,"same-owner live network map only");
        Assert(snapshot.Peers.All(p=>p.Name!=secret&&!p.Name.Contains('<')&&!p.Name.Any(char.IsControl)),"strip controls and reject foreign, shared, tagged, stale and non-overlay peers");
        Assert(snapshot.Peers.Count(p=>p.CanSend)==1&&snapshot.Peers.Single(p=>p.CanSend).Platform=="macOS","Taildrop eligibility must be explicitly advertised");
        var client=new DemoTail(snapshot);
        bool route=true;
        var serviceLayer=new MeshManager(client,(a,b)=>route&&a==local&&b!=local);
        var page=await serviceLayer.Load();
        var json=JsonSerializer.Serialize(page,Data.Json);
        Assert(!json.Contains(secret)&&!json.Contains("privateid")&&!json.Contains("6501")&&!json.Contains("PublicKey"),
            "no machine identifiers, keys, private relay addresses, accounts or auth URLs in page state");
        Assert(page.Items.Length==3&&page.Items.Select(p=>p.Key).Distinct().Count()==3,"each displayed device uses an ephemeral selector");
        string k=page.Items.Single(p=>p.Ip==machine).Key;
        Assert(await serviceLayer.CopyAddress(page.Self!.Key)==local&&await serviceLayer.CopyAddress(k)==machine,
            "address copy is limited to authenticated self and eligible peer");
        Assert((await serviceLayer.Test(k)).Ms==17&&client.Pings==1&&client.Destination==machine,"mock user-triggered connectivity check targets exact peer");
        static async Task Refused(Func<Task> action,string message)
        {
            try{await action();}catch(InvalidOperationException){Assert(true,message);return;}
            throw new Exception(message);
        }
        await Refused(()=>serviceLayer.Test(machine),"raw IP cannot replace UI selector");
        await Refused(()=>serviceLayer.Test("--help"),"no flags from UI");
        await Refused(()=>serviceLayer.Test(page.Items.Single(p=>!p.Online).Key),"offline device disabled");
        var progress=new Progress<long>();
        using var contents=new MemoryStream(Encoding.UTF8.GetBytes("fixture-data"));
        Task Send()=>serviceLayer.Send(k,"fixture.txt",contents,progress,CancellationToken.None);
        route=false;
        await Refused(()=>Send(),"file transfer refused if another VPN owns the route");
        await Refused(()=>serviceLayer.Test(k),"peer probe refused on an unexpected route");
        route=true;
        client.Value=snapshot with{UsesExit=!snapshot.UsesExit};
        await Refused(()=>Send(),"exit node selection change invalidates the last confirmation");
        await Refused(()=>serviceLayer.Change(page.Session,false),"require refresh when a different exit configuration is detected");
        client.Value=snapshot with{User=551};
        await Refused(()=>Send(),"account switch invalidates previous selection");
        client.Value=snapshot with{Self=snapshot.Self! with{DeviceId="different"}};
        await Refused(()=>Send(),"local device identity change requires refresh");
        MeshSnapshot Replace(Func<MeshPeer,MeshPeer> fn)=>snapshot with{Peers=snapshot.Peers.Select(n=>n.Address==machine?fn(n):n).ToArray()};
        client.Value=Replace(n=>n with{DeviceId="replaced"});
        await Refused(()=>Send(),"refuse address reused by another device");
        client.Value=Replace(n=>n with{Address="100.79.21.13"});
        await Refused(()=>Send(),"peer address change invalidates confirmation");
        client.Value=Replace(n=>n with{Name="new label"});
        await Refused(()=>Send(),"device renamed while the file picker is open");
        client.Value=Replace(n=>n with{CanSend=false});
        await Refused(()=>Send(),"transfer permission is rechecked before send");
        Assert(client.Uploads==0&&client.Pings==1&&contents.Position==0,"denied actions neither contact peers nor read the file");
        client.Value=snapshot;
        await Send();
        Assert(client.Uploads==1&&client.Sent==contents.Length&&client.Destination==machine,"one selected in-memory file is streamed only to the verified mock target");
        using(var cancel=new CancellationTokenSource())
        {
            cancel.Cancel();bool cancelled=false;
            try{await serviceLayer.Send(k,"ignored",contents,progress,cancel.Token);}catch(OperationCanceledException){cancelled=true;}
            Assert(cancelled&&client.Uploads==1,"canceled send cannot start a transfer");
        }
        var next=await serviceLayer.Load();
        await Refused(()=>serviceLayer.Test(k),"page refresh expires stale capabilities");
        await Refused(()=>serviceLayer.Change(page.Session,false),"reject stale disconnect");
        await Refused(()=>serviceLayer.Change(next.Session,true),"cannot replay connect against a running session");
        await serviceLayer.Change(next.Session,false);
        await Refused(()=>serviceLayer.Change(next.Session,false),"disconnect consumed once");
        client.Value=MeshSnapshot.Unavailable("stopped");
        var paused=await serviceLayer.Load();
        await serviceLayer.Change(paused.Session,true);
        Assert(client.Disconnects==1&&client.Connects==1,"explicit disconnect and reconnect are not repeated");
        root["BackendState"]="NeedsLogin";
        Assert(Parse() is {State:"login",Connected:false,Peers.Length:0},"login state never exposes old peers");
        root["BackendState"]="Future";
        Assert(Parse().State=="unavailable","unknown backend state fails closed");
        root["BackendState"]="Running";
        own["UserID"]=0;
        Assert(Parse().State=="restricted","missing or tagged identity is not trusted");
        own["UserID"]=6501;
        root["Peer"]!["duplicate"]=Node("third","Duplicate",machine);
        Assert(Parse().State=="restricted","duplicate overlay addresses fail closed");
        Assert(new[]{"100.64.0.1","100.127.255.254"}.All(MeshSnapshot.IsAddress)&&
            new[]{"100.63.255.254","100.128.0.1","100.100.100.100","127.0.0.1","localhost","100.64.0.1:3389","100.64.0.1 --help","::1","::ffff:100.65.0.1"}.All(s=>!MeshSnapshot.IsAddress(s)),
            "canonical private Tailscale IPv4 selectors only");
        Assert(LocalTailscale.PingArguments(machine).SequenceEqual(new[]{"ping","--c=3","--timeout=2s","--until-direct=false",machine}),"bounded probe accepts working relay paths without requiring direct traversal");
        Assert(LocalTailscale.DropArguments(machine,"文件 name.txt").SequenceEqual(new[]{"file","cp","--update-interval=0s","--name=文件 name.txt","-",machine+":"}),"file command uses separate arguments and stdin, never a local path");
        Invalid(()=>LocalTailscale.DropArguments("example.invalid","a.txt"),"reject unknown drop target");
        Invalid(()=>LocalTailscale.DropArguments(machine,"../outside"),"reject nested transfer names");
        Invalid(()=>MeshFiles.LocalFile(@"\\server\share\note"),"block network file paths before touching filesystem");
        Invalid(()=>MeshFiles.LocalFile(@"C:\folder\file.txt:secret"),"reject alternate data streams");
        Invalid(()=>MeshFiles.LocalFile(@"C:\folder\shortcut.lnk"),"refuse Windows shell shortcuts");
        Invalid(()=>MeshFiles.LocalFile(@"C:\folder\shortcut.URL"),"exclude internet shortcuts");
        Assert(!MeshFiles.SafeName("abc\u202Etest")&&!MeshFiles.SafeName("-")&&!MeshFiles.SafeName("a\nb")&&MeshFiles.SafeName("外出文档.pdf"),
            "no filename control characters, bidi overrides or ambiguous stdin sentinels");
        var temp=Data.FileName("mesh-demo.txt");File.WriteAllText(temp,"demo");
        using(var f=MeshFiles.LocalFile(temp))Assert(f.CanRead&&!f.CanWrite&&f.Length==4,"picker file held read-only");
        var win=snapshot.Peers.Single(n=>n.Platform=="Windows"&&n.Online);
        var cmd=Desktop.DesktopCommand(win);
        Assert(cmd.FileName==Path.Combine(Environment.SystemDirectory,"mstsc.exe")&&!cmd.UseShellExecute&&
            cmd.ArgumentList.SequenceEqual(new[]{"/v:"+win.Address,"/prompt","/public"}),"RDP only via system client with credential prompt and public mode");
        Invalid(()=>Desktop.DesktopCommand(win with{Platform="macOS"}),"no Windows desktop action on Mac targets");
        Invalid(()=>Desktop.DesktopCommand(win with{Address="198.51.100.1"}),"RDP rejects public destinations");
        MeshPing Ping(string content)=>MeshPing.Parse(Encoding.UTF8.GetBytes(content),machine);
        string pong="pong from fixture ("+machine+") via ";
        Assert(Ping(pong+"DERP(xy) in 32ms\n"+pong+"198.51.100.8:41641 in 7ms\n")==new MeshPing("direct",7),"direct reply supersedes initial relay without exposing endpoint");
        Assert(Ping(pong+"peer-relay(example) in 42.5ms\n").Kind=="relay"&&Ping(pong+"DERP(xy) in 11ms").Kind=="relay","distinguish encrypted relay results");
        Assert(Ping("unknown") is {Kind:"timeout",Ms:null}&&Ping("pong from hidden (100.100.1.1) via DERP(xy) in 1ms").Ms==null,
            "unknown ping output or different peer never implies success");
        var network=FixtureNetwork();
        var adapter=new Adapter("nic:mesh","Tailscale","Tailscale Tunnel","vpn",true,77,[local],[]);
        Assert(TunnelPlan.Blocker(network with{Adapters=[..network.Adapters,adapter]})?.Contains("Tailscale")==true&&
            TunnelPlan.Blocker(network with{Adapters=[..network.Adapters,adapter with{Online=false}]})==null,
            "reject an unverified Tailscale adapter without stopping any service");
        Assert(MeshSnapshot.OwnsAddress(adapter,local)&&MeshSnapshot.OwnsAddress(adapter with{Description="Tailscale Tunnel #2"},local)&&
            !MeshSnapshot.OwnsAddress(adapter with{Description="Another VPN"},local)&&!MeshSnapshot.OwnsAddress(adapter,machine),
            "renaming an unrelated VPN cannot make it the trusted Tailscale route");
        var both=TunnelPlan.Blocker(network with{V2Running=true,Adapters=[..network.Adapters,adapter]});
        Assert(both?.Contains("Tailscale")==true&&both.Contains("v2rayN"),"both conflicts are explained before starting protection");
        var storage=Path.Combine(Data.Folder,"config-compat");
        Assert(Data.StorageAt(storage)==Path.Combine(storage,"CakeNet"),"new installs use CakeNet");
        Directory.CreateDirectory(Path.Combine(storage,"FlowRoute"));File.WriteAllText(Path.Combine(storage,"FlowRoute","rules.json"),"{}");
        Assert(Data.StorageAt(storage)==Path.Combine(storage,"FlowRoute"),"retain prior account data in place on upgrade");
        using(var fake=File.OpenRead(Environment.ProcessPath!))Assert(!OfficialTailscale.Valid(fake),"network helper rejects non-Tailscale executable");
    }
}
