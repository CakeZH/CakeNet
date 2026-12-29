using FlowRoute;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

internal static partial class Checks
{
    static NetworkView FixtureNetwork()
    {
        var wifi=new Adapter("nic:"+Guid.NewGuid().ToString("B"),"Work Wi-Fi","Wireless","wifi",true,80,[],[]);
        return new([wifi],[
            new RouteInfo("0.0.0.0/0",wifi.Id,80,1,35,"192.168.1.1",false),
            new RouteInfo("::/0",wifi.Id,80,1,35,"::",false)],[],false,"未启用",false,false);
    }
    static async Task DeviceTests(Config config,NetworkView live)
    {
        var clean=FixtureNetwork();
        var wifi=clean.Adapters[0];
        var vpn=new Adapter("nic:"+Guid.NewGuid().ToString("B"),"VPN demo","Acme","vpn",true,81,[],[]);
        var sample=new Scene("scene","device","route",[
            new(Data.Id(),"app",Environment.ProcessPath!,"Checks","v2ray"),
            new(Data.Id(),"domain","*.corp.test","",vpn.Id),
            new(Data.Id(),"domain","files.corp.test","","block"),
            new(Data.Id(),"ip","192.168.0.0/16","",wifi.Id),
            new(Data.Id(),"ip","2001:db8::/48","",vpn.Id),
            new(Data.Id(),"domain","disabled.test","","block",false)
        ]);
        if(live.Proxy!="未启用"||live.V2Running)
            Assert(TunnelPlan.Blocker(live)!=null,"do not stack current global proxy or tunnel");
        Assert(TunnelPlan.Blocker(clean)==null,"clean device preflight");
        Assert(TunnelPlan.Blocker(clean with {Managed=true})!=null,"reject managed proxy policy");
        Assert(TunnelPlan.Blocker(clean with {V2Running=true})!=null,"reject competing v2rayN session");
        Assert(TunnelPlan.Blocker(clean with {Adapters=[wifi,vpn with{Name="xray_tun"}]})!=null,"reject conflicting TUN");
        Assert(TunnelPlan.Blocker(clean with{AutoConfig=true})!=null&&TunnelPlan.Blocker(clean with{Proxy="local"})!=null,
            "do not change another active proxy");
        Assert(TunnelPlan.Blocker(clean with {Adapters=[wifi,vpn],Routes=[..clean.Routes,
            new("0.0.0.0/1",vpn.Id,vpn.Index,1,2,"",false)]})!=null,"refuse competing split default");
        Assert(TunnelPlan.Blocker(clean with {Adapters=[]})!=null,"reject missing network interface");
        var tun=vpn with{Name=TunnelPlan.Name,Dns=[TunnelPlan.Resolver]};
        RouteInfo[] routed=[..clean.Routes,new("0.0.0.0/0",tun.Id,tun.Index,0,0,"",false)];
        Assert(TunnelPlan.Installed([wifi,tun],routed)==tun&&TunnelPlan.Installed([wifi,tun],clean.Routes)==null&&
            TunnelPlan.Installed([wifi,tun with{Dns=[TunnelPlan.Resolver,"192.168.0.1"]}],routed)==null,
            "check installed tunnel, default route and exclusive DNS");
        var protectedScene=TunnelPlan.ProtectedScene(sample);
        Assert(protectedScene.Fallback=="v2ray"&&protectedScene.Rules.Count==5&&protectedScene.Rules.Count(r=>r.Exit=="block")==1&&
            protectedScene.Rules.All(r=>r.Exit is "block" or "v2ray")&&sample.Fallback=="route"&&sample.Rules[1].Exit==vpn.Id,
            "preserve block rules and original data without permitting old bypasses");
        var first=new NodeSpec("vless","edge.example",443,"10000000-0000-4000-8000-100000000001",Security:"tls",Network:"ws");
        var second=new NodeSpec("socks","exit.example",4080,"demo","user");
        var plan=new TunnelPlan(new(second,first,null),"203.0.113.1",sample.Rules);
        var fake=plan.Build(clean);
        var root=JsonNode.Parse(fake)!;
        var routing=root["routing"]!["rules"]!.AsArray();
        var outputs=root["outbounds"]!.AsArray();
        var input=root["inbounds"]![0]!;
        Assert(routing.First(r=>r!["domain"]!=null)!["domain"]![0]!.ToString()=="full:files.corp.test","TUN exact domain before broader suffix");
        Assert(input["protocol"]!.ToString()=="tun"&&root["inbounds"]!.AsArray().Count==1&&
            input["settings"]!["autoSystemWfpBlockLeak"]![0]!.ToString()=="all","TUN only with built-in WFP leak blocking");
        Assert(outputs[0]!["protocol"]!.ToString()=="blackhole"&&!fake.Contains("freedom")&&
            !fake.Contains("disabled.test")&&routing.Last()!["outboundTag"]!.ToString()=="proxy",
            "default deny, selected outbound only and no direct exceptions");
        Assert(outputs[1]!["streamSettings"]!["sockopt"]!["dialerProxy"]!.ToString()=="hop1"&&
            outputs[2]!["settings"]!["address"]!.ToString()==plan.Endpoint&&
            outputs[2]!["streamSettings"]!["tlsSettings"]!["serverName"]!.ToString()==first.Host&&
            outputs[2]!["streamSettings"]!["wsSettings"]!["host"]!.ToString()==first.Host,
            "preserve chain, TLS name and WS hostname when pinning first hop");
        Assert(root["dns"]!["disableFallback"]!.GetValue<bool>()&&root["dns"]!["queryStrategy"]!.ToString()=="UseIPv4"&&
            root["dns"]!["servers"]!.AsArray().Single()!.ToString()==TunnelPlan.DnsUrl&&
            routing[0]!["outboundTag"]!.ToString()=="proxy"&&routing[0]!["inboundTag"]![0]!.ToString()=="resolver"&&
            routing[1]!["outboundTag"]!.ToString()=="deny"&&routing[1]!["ip"]![0]!.ToString()=="100.64.0.0/10"&&
            routing[2]!["outboundTag"]!.ToString()=="dns-out"&&routing[2]!["port"]!.ToString()=="53",
            "one HTTPS resolver via the selected chain, no system DNS fallback");
        var wire=JsonSerializer.SerializeToUtf8Bytes(plan,Data.Json);
        Assert(JsonSerializer.Deserialize<TunnelPlan>(wire,Data.Json)!.Build(clean)==fake,"worker rebuilds the same allowlisted plan");
        await Engine.CheckConfig(fake);
        Assert(true,"bundled Xray accepts protected TUN, DNS, IPv4/IPv6, chain and app rules");
        Invalid(()=>TunnelPlan.WithAddress(first with{Host="203.0.113.9"},plan.Endpoint),"cannot replace a literal first hop");
        Invalid(()=>TunnelPlan.WithAddress(first,"127.0.0.1"),"reject local relay as external endpoint");
        Invalid(()=>(plan with {Endpoint=TunnelPlan.Resolver}).Build(clean),"reject endpoint collision with resolver");
        Invalid(()=>(plan with {Path=new(first with{Port=53},null,null)}).Build(clean),"reject endpoint exception on DNS port");
        Invalid(()=>(plan with {Path=new(first with{Protocol="freedom"},null,null)}).Build(clean),"reject unsupported protocols in privileged plan");
        GuardTests();
        await ProtectedMeshChecks(plan);
        await SplitTests();
        await ResolverTests();
        await LoopbackRouting(clean,false);
        await LoopbackRouting(clean,true);
        await LoopbackRouting(clean,true,true);
        await LoopbackRouting(clean,true,true,true);
        await LoopbackRouting(clean,false,deviceIp:true);
        await LoopbackRouting(clean,true,deviceIp:true);
        await MonitorTests();
        Assert(TunnelPlan.Unsupported(new(first with {Host="2001:db8::2"},null,null))=="仅 IPv6"&&
            TunnelPlan.Unsupported(new(first with {Host="2001:db8::2"},first,null))==null,
            "eligibility checks only the actual first hop and preserves chained node support");
        SiteTests();
    }

    static void GuardTests()
    {
        Assert(Marshal.SizeOf<TrafficGuard.Session>()==72&&Marshal.SizeOf<TrafficGuard.Filter>()==200&&
            Marshal.SizeOf<TrafficGuard.SubLayer>()==72&&Marshal.SizeOf<TrafficGuard.Condition>()==40&&
            Marshal.OffsetOf<TrafficGuard.Condition>("Data").ToInt64()==24,"WFP x64 SDK layout");
        var ip=IPAddress.Parse("203.0.113.9");
        var locked=TrafficGuard.Rules().ToArray();
        var ready=TrafficGuard.Rules(55,ip,8443).ToArray();
        static bool Denied(TrafficGuard.GuardRule[] set,int nic=7,int proto=6,int port=443,int local=31000,
            bool v6=false,string address="198.51.100.1",uint flags=0)
        {
            var packet=new Dictionary<Guid,ulong>{
                [TrafficGuard.InterfaceIndex]=(uint)nic,[TrafficGuard.Protocol]=(uint)proto,[TrafficGuard.RemotePort]=(uint)port,
                [TrafficGuard.LocalPort]=(uint)local,[TrafficGuard.Flags]=flags,
                [TrafficGuard.RemoteAddress]=BinaryPrimitives.ReadUInt32BigEndian(IPAddress.Parse(address).GetAddressBytes())};
            return set.Any(rule=>rule.Layer==(v6?TrafficGuard.V6:TrafficGuard.V4)&&
                (rule.ProtocolInterval is not TrafficGuard.Interval range||((ulong)proto>=range.Low.Value&&(ulong)proto<=range.High.Value))&&
                rule.Conditions.All(c=>c.Match switch
            {
                TrafficGuard.Equal=>packet[c.Field]==c.Data.Value,TrafficGuard.NotEqual=>packet[c.Field]!=c.Data.Value,
                TrafficGuard.Less=>packet[c.Field]<c.Data.Value,TrafficGuard.Greater=>packet[c.Field]>c.Data.Value,
                TrafficGuard.NoneSet=>(packet[c.Field]&c.Data.Value)==0,_=>throw new InvalidDataException()
            }));
        }
        int ranges=0;
        foreach(var rule in ready)
        {
            TrafficGuard.NativeConditions(rule,(p,n)=>{
                for(int i=0;i<n;i++)
                {
                    var cond=Marshal.PtrToStructure<TrafficGuard.Condition>(p+40*i);
                    if(cond.Match!=TrafficGuard.Between)continue;
                    var interval=Marshal.PtrToStructure<TrafficGuard.Interval>((IntPtr)(long)cond.Data.Value);
                    if(cond.Data.Type==258&&interval.Equals(rule.ProtocolInterval)&&interval.High.Type==1&&interval.Low.Type==1)ranges++;
                }
            });
        }
        Assert(ranges==7&&Marshal.SizeOf<TrafficGuard.Interval>()==32,"native protocol interval pointers match SDK layout and requested bounds");
        Assert(Enumerable.Range(0,256).All(p=>Denied(locked,7,p)&&Denied(ready,7,p)&&Denied(locked,7,p,v6:true)&&Denied(ready,7,p,v6:true)),
            "all protocol numbers include physical traffic and crash-state blocking");
        Assert(!Denied(locked,7,58,local:135,v6:true)&&Denied(ready,7,58,local:128,v6:true)&&Denied(locked,7,1,local:8)
            &&!Denied(ready,55,1,local:8),"preserve neighbor discovery, block physical ICMP echo");
        foreach(int protocol in new[]{6,17})
        {
            Assert(Denied(locked,55,protocol)&&Denied(locked,7,protocol,8443,address:ip.ToString())&&
                Denied(locked,7,protocol,v6:true),"block physical and tunnel traffic during startup/failure "+protocol);
            Assert(Denied(ready,7,protocol,53)&&Denied(ready,7,protocol,853)&&Denied(ready,7,protocol,443)&&
                Denied(ready,7,protocol,3478)&&!Denied(ready,55,protocol,443),"outside DNS, HTTPS and STUN denied, tunnel allowed "+protocol);
            Assert(Denied(ready,7,protocol,8443)&&Denied(ready,7,protocol,443,address:ip.ToString())&&
                !Denied(ready,7,protocol,8443,address:ip.ToString()),"endpoint requires both address and port "+protocol);
            Assert(Denied(ready,55,protocol,v6:true)&&Denied(ready,7,protocol,8443,v6:true)&&!Denied(ready,7,protocol,flags:1),
                "block non-loopback IPv6 including endpoint port "+protocol);
        }
        Assert(!Denied(locked,7,17,67,68)&&!Denied(ready,7,17,547,546,true)&&Denied(ready,7,17,53,68)&&
            Denied(ready,7,17,67,8888)&&Denied(ready,7,17,53,546,true),"narrow DHCP exception, no arbitrary DNS via DHCP ports");
    }

    static async Task ResolverTests()
    {
        Assert(await ProtectedDns.Pin("203.0.113.1")=="203.0.113.1","literal first hop needs no external resolver");
        Assert(new[]{"localhost","::1","fe80::1","0.0.0.0","10.0.0.1","172.29.1.1","169.254.1.1","100.100.100.100",
            "192.168.1.1","198.18.254.1","224.0.0.1","127.1"}.All(a=>!ProtectedDns.Allowed(a)),"no loopback, private or IPv6 first-hop pins");
        int count=0;
        using var fixture=new HttpClient(new FixtureHttp(req=>{
            count++;
            Assert(req.RequestUri?.AbsoluteUri=="https://cloudflare-dns.com/dns-query?type=A&name=edge.example"&&
                req.Headers.Accept.Single().MediaType=="application/dns-json","HTTPS bootstrap sends only first hop and query type");
            return new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent("""{"Status":0,"Answer":[{"type":1,"data":"10.0.0.1"},{"type":1,"data":"203.0.113.9"}]}""")};
        }));
        Assert(await ProtectedDns.Lookup(fixture,"edge.example")=="203.0.113.9"&&count==1,"pin verified public answer from fixture");
        using var unavailable=new HttpClient(new FixtureHttp(_=>new(HttpStatusCode.ServiceUnavailable)));
        bool refused=false;
        try{await ProtectedDns.Lookup(unavailable,"edge.example");}catch(InvalidDataException){refused=true;}
        Assert(refused,"no fallback from unavailable encrypted resolver");
        var query=ProtectedDns.Query();
        byte[] reply=[..query,192,12,0,1,0,1,0,0,0,60,0,4,203,0,113,8];
        reply[2]=0x81;reply[3]=0x80;reply[7]=1;
        Assert(ProtectedDns.Answer(query,reply)&&!ProtectedDns.Answer(query,query),"recognize DNS readiness reply");
        byte[] plain=[..reply[..29],..query[12..^4],..reply[31..]];
        Assert(ProtectedDns.Answer(query,plain)&&!ProtectedDns.Answer(query,plain[..^1]),"accept uncompressed DNS with complete record only");
        reply[^4]=10;Assert(!ProtectedDns.Answer(query,reply),"do not report ready for private DNS answer");reply[^4]=203;
        reply[0]^=1;
        Assert(!ProtectedDns.Answer(query,reply),"reject unrelated reply");
    }

    static async Task MonitorTests()
    {
        var stop=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var exit=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        static async Task<bool> Broken(Task t)
        {
            try{await t.WaitAsync(TimeSpan.FromSeconds(2));return false;}catch(IOException){return true;}
        }
        var failed=Tunnel.MonitorSession(stop.Task,exit.Task,()=>true,_=>Task.FromResult(false),2,5);
        Assert(await Broken(failed),"failed periodic DNS readiness check enters blocked state");
        var route=Tunnel.MonitorSession(stop.Task,exit.Task,()=>false,_=>Task.FromResult(true),2,500);
        Assert(await Broken(route),"unhealthy WFP or route enters blocked state without waiting for heartbeat");
        var start=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool canceled=false;
        var active=Tunnel.MonitorSession(stop.Task,exit.Task,()=>true,token=>{
            token.Register(()=>canceled=true);start.SetResult();return new TaskCompletionSource<bool>().Task;
        },1,2);
        await start.Task.WaitAsync(TimeSpan.FromSeconds(2));exit.SetResult();
        Assert(await Broken(active)&&canceled,"core exit preempts a slow DNS probe");
        var stay=new TaskCompletionSource();
        var normal=Tunnel.MonitorSession(stop.Task,stay.Task,()=>true,_=>Task.FromResult(true),1,10);
        stop.SetResult();await normal.WaitAsync(TimeSpan.FromSeconds(2));
        Assert(normal.IsCompletedSuccessfully,"explicit stop releases monitoring without a failure lock");
    }

    static void SiteTests()
    {
        Assert(PrivacySites.List.Count==6&&PrivacySites.List.Select(x=>x.Id).Distinct().Count()==6&&
            PrivacySites.List.All(s=>s.Allows(s.Url)&&PrivacySites.Get(s.Id)==s),"six unique, fixed HTTPS testing destinations");
        var item=PrivacySites.Get("ip");
        Assert(new[]{"http://ipcheck.ing/","file:///C:/tmp/x","https://ipcheck.ing.example/","https://ipcheck.ing:8443/",
            "https://x@ipcheck.ing/","https://ipcheck.ing@bad.example/","https://cakenet.invalid/","data:text/html,hello","ms-settings:network-vpn"}
            .All(url=>!item.Allows(url)),"reject external navigation, credentials, unknown hosts, custom schemes and non-HTTPS");
        bool unknown=false;
        try{PrivacySites.Get("https://example.com");}catch(InvalidOperationException){unknown=true;}
        Assert(unknown,"desktop accepts site IDs, never arbitrary URLs");
    }

    // Replace only the real device and physical peer with loopback fixtures. Nothing
    // listens on a nonlocal address and the receiving HTTP proxy never forwards.
    private static int DualPort()
    {
        for(int trial=0;trial<50;trial++)
        {
            using var tcp=new TcpListener(IPAddress.Loopback,0);
            tcp.Start();
            var endpoint=(IPEndPoint)tcp.LocalEndpoint;
            try{
                using var udp=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp);
                udp.ExclusiveAddressUse=true;
                udp.Bind(endpoint);
                return endpoint.Port;
            }
            catch(SocketException){ }
        }
        throw new IOException("Cannot allocate TCP/UDP loopback ports.");
    }
    static async Task LoopbackRouting(NetworkView clean,bool dns,bool udp=false,bool answer=false,bool deviceIp=false)
    {
        using var sink=new TcpListener(IPAddress.Loopback,0);
        sink.Start();
        int port=udp?DualPort():FreePort(),fixturePort=((IPEndPoint)sink.LocalEndpoint).Port;
        var peer=new NodeSpec("http","203.0.113.2",fixturePort,"");
        var plan=new TunnelPlan(new(peer,null,null),peer.Host,[]);
        var root=JsonNode.Parse(plan.Build(clean))!;
        root["outbounds"]![1]!["settings"]!["address"]="127.0.0.1";
        root["dns"]!["servers"]![0]="https://127.0.0.2/dns-query";
        if(answer)root["dns"]!["hosts"]=new JsonObject{["example.com"]="203.0.113.2"};
        var sniff=root["inbounds"]![0]!["sniffing"]!.DeepClone();
        var settings=new JsonObject{["address"]=deviceIp?"100.72.1.7":"127.0.0.2",["network"]=udp?"tcp,udp":"tcp",["port"]=dns?53:8443};
        root["inbounds"]=new JsonArray(new JsonObject{["tag"]="device",["listen"]="127.0.0.1",["port"]=port,
            ["protocol"]="dokodemo-door",["settings"]=settings});
        if(deviceIp)root["inbounds"]![0]!["sniffing"]=sniff;
        using var core=new Engine();
        using var timeout=new CancellationTokenSource(6500);
        var token=timeout.Token;
        await core.StartConfig(root.ToJsonString(),port,token);
        using var sender=new TcpClient();
        using var datagram=new UdpClient(AddressFamily.InterNetwork);
        byte[] query=ProtectedDns.Query();
        if(udp)
        {
            // StartConfig waits for the TCP listener. Xray may bind its separate
            // UDP socket slightly later. Windows returns WSAECONNRESET if we
            // ask for a reply before the UDP bind instead of queuing the packet.
            var endpoint=new IPEndPoint(IPAddress.Loopback,port);
            var stack=System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties();
            while(!stack.GetActiveUdpListeners().Contains(endpoint))
            {
                if(!core.Running)throw new IOException("DNS fixture exited before its UDP listener was ready");
                await Task.Delay(15,token);
            }
            await datagram.SendAsync(query,endpoint,token);
        }
        else
        {
            await sender.ConnectAsync(IPAddress.Loopback,port,token);
            byte[] request=dns?[0,(byte)query.Length,..query]:Encoding.ASCII.GetBytes(deviceIp?"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n":"test");
            await sender.GetStream().WriteAsync(request,token);
        }
        if(deviceIp)
        {
            var receive=sender.GetStream().ReadAsync(new byte[1].AsMemory(),token).AsTask();
            using var cancelWait=CancellationTokenSource.CreateLinkedTokenSource(token);
            var escaped=sink.AcceptTcpClientAsync(cancelWait.Token).AsTask();
            await Task.WhenAny(escaped,receive);
            bool closed=false;
            if(receive.IsCompleted)
            {
                try{closed=await receive==0;}catch(IOException e) when(e.InnerException is SocketException){closed=true;}
            }
            cancelWait.Cancel();
            if(escaped.IsCompletedSuccessfully)escaped.Result.Dispose();
            Assert(closed&&!escaped.IsCompletedSuccessfully&&!sink.Pending(),"real Xray drops a stale Tailscale "+(dns?"DNS lookup":"HTTP connection with sniffable host")+" before reaching the node");
            return;
        }
        if(answer)
        {
            var packet=await datagram.ReceiveAsync(token);
            Assert(ProtectedDns.Answer(query,packet.Buffer)&&!sink.Pending(),"DNS readiness parser accepts a real Xray UDP response from a fixture record");
            return;
        }
        using var recipient=await sink.AcceptTcpClientAsync(token);
        using var reader=new StreamReader(recipient.GetStream());
        string? line=await reader.ReadLineAsync(token);
        string expected=dns?"127.0.0.2:443":"127.0.0.2:8443";
        Assert(line?.StartsWith("CONNECT "+expected+" ")==true,dns?
            "running Xray sends intercepted "+(udp?"UDP":"TCP")+" DNS to HTTPS resolver via proxy (loopback)":
            "running Xray sends IPv4 application traffic via the selected proxy (loopback)");
    }
}
