using FlowRoute;
using System.Net.NetworkInformation;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

internal static partial class Checks
{
    // Optional, read only. A synthetic destination is evaluated against
    // current tables. No socket is bound, no lookup or connection is made.
    static void SshRoutePreview()
    {
        var adapters=Networks.Adapters();
        var routes=Routes.Read(adapters);
        var protectedAdapter=TunnelPlan.Installed(adapters,routes);
        const string fixture="10.203.166.77";
        var selected=SshRoute.Select(fixture,adapters,routes);
        Assert(selected.Index!=protectedAdapter?.Index&&adapters.Any(a=>a.Id==selected.Nic&&a.Kind is "wired" or "wifi"),
            "the selected SSH uplink is a physical Wi-Fi or Ethernet interface");
        Assert(selected.Current(),"read-only route check is stable and uses a single direct interface");
        if(protectedAdapter!=null)
        {
            var without=SshRoute.Select(fixture,adapters.Where(a=>a.Index!=protectedAdapter.Index).ToArray(),
                routes.Where(r=>r.Index!=protectedAdapter.Index).ToArray());
            Assert(without==selected,"live protected adapter and the same table without its routes produce an identical SSH path");
        }
        var resolvers=SshLanDns.Current();
        Assert(resolvers.Length<=2&&resolvers.All(p=>p.Index==selected.Index&&p.Nic==selected.Nic&&p.Source==selected.Source&&
            SshRoute.IsHost(p.Target)&&adapters.Single(a=>a.Id==p.Nic).Dns.Contains(p.Target)),
            "eligible private DNS servers belong to the same verified uplink without sending a query");
        Console.WriteLine($"Protected SSH resolver candidates: {resolvers.Length}");
        Console.WriteLine(protectedAdapter==null?"Mode: no active TUN":"Mode: active CakeNetTun");
    }
    static async Task SshChecks()
    {
        SshGuardCases();
        await MacAccessChecks();
        await SshProfileChecks();
        await SshDnsChecks();
        const long eightHours=8*60*60*1000;
        Assert(SshBroker.Remaining(0,0)==480&&SshBroker.Remaining(eightHours-1,0)==1&&
            SshBroker.Remaining(1000,eightHours)==0&&SshBroker.Remaining(eightHours,-86400000)==0,
            "neither long sleep nor a wall-clock rollback can extend the eight-hour SSH grant");
        using var component=new NativeLink();
        Assert(!component.SharingSsh&&component.Ssh==null,"no SSH consent on startup");
        await component.StopSsh();
        Assert(!component.IsOpen&&!component.SharingSsh,"revocation never starts a client");
        string command=SshCommand.Build(PairSelf,"172.16.16.28","lab_4");
        Assert(command=="ssh -a -x -S none -o ProxyCommand=none -o ClearAllForwardings=yes -o PermitLocalCommand=no -o ServerAliveInterval=30 -o ServerAliveCountMax=6 -o StrictHostKeyChecking=ask -o HostKeyAlias=172.16.16.28 -p 2222 lab_4@127.0.0.1"&&
            SshCommand.Build(PairSelf,"192.168.10.2","").EndsWith("2222 127.0.0.1")&&
            SshCommand.Mask("10.99.2.7")=="10.•••.•••.7","SSH copy is plain text with separate server identity, no agent or arbitrary command");
        var alias=SshCommand.Build(PairSelf,"192.168.12.34","work-fixture",true);
        Assert(alias.EndsWith(" -p 2222 -o HostName=127.0.0.1 work-fixture")&&alias.Contains("ProxyCommand=none")&&
            alias.Contains("ClearAllForwardings=yes")&&!alias.Contains("IdentityFile"),"alias overrides transport only and leaves keys on the Mac");
        var clipboard=SshCommand.ForClipboard(alias);
        Assert(clipboard.GetText()==alias&&clipboard.GetDataPresent("ExcludeClipboardContentFromMonitorProcessing",false),
            "SSH clipboard payload requests no history or cloud synchronization without touching the real clipboard");
        Invalid(()=>SshCommand.Profile("",true),"empty alias cannot be copied");
        Invalid(()=>SshCommand.Profile("192.168.1.1",true),"no substitute IP in alias field");
        foreach(string bad in new[]{"-i","-oProxyCommand=x","user@host","a b","a\n","a;echo","$(whoami)","%ADMIN%","root|cmd",new string('x',129)})
            Invalid(()=>SshCommand.User(bad),"reject unsafe SSH login");
        foreach(string bad in new[]{"10.1.2.3:22","10.2.1.0/24","127.0.0.1","10.0.0.255","192.168.12.0","224.0.0.1","169.254.169.254",
                "100.64.0.1","100.100.100.100","198.18.254.1","198.19.19.1","::1","::ffff:10.0.0.1","172.15.255.254","172.32.0.1",
                "192.169.1.1","192.168.001.2","0x0a000001","server.local","1.1.1.1","10.0.0.1\n","192.168.1.1;whoami","10.1.2.3%1",""})
            Invalid(()=>SshRoute.Check(bad),"reject unsafe or non-canonical SSH target");
        Assert(new[]{"10.1.2.3","172.16.0.1","172.31.255.254","192.168.45.2"}.All(SshRoute.IsHost),"all three private ranges supported");
        var wifi=FixtureNetwork().Adapters[0] with{Addresses=["192.168.1.70"],Dns=["192.168.1.8"]};
        var tun=wifi with{Id="nic:tun",Index=99,Name=TunnelPlan.Name,Kind="vpn",Addresses=["198.18.254.1"]};
        var vpn=tun with{Id="nic:foreign",Index=91,Name="other tunnel"};
        var home=new RouteInfo("0.0.0.0/0",wifi.Id,80,2,36,"192.168.1.1",false);
        var lab=home with{Network="192.168.1.0/24",Local=true,Gateway="0.0.0.0"};
        var route=tun.Id;
        var proxy=home with{Nic=route,Index=99,Metric=0,InterfaceMetric=0,Gateway="0.0.0.0"};
        var competing=proxy with{Index=vpn.Index,Nic=vpn.Id};
        var xray=vpn with{Name="xray_tun"};
        Assert(SshRoute.UplinkIssue([wifi,tun,xray],[home,lab,proxy],true)=="",
            "an idle extra adapter or the protected CakeNet default does not flag a conflict");
        Assert(SshRoute.UplinkIssue([wifi,xray],[home,lab,competing],true)=="xray"&&
            SshRoute.UplinkIssue([wifi,xray],[home,lab,competing],false)=="vpn"&&
            SshRoute.UplinkIssue([wifi,vpn],[home,lab,competing],true)=="vpn",
            "only suggest v2rayN for its active matching tunnel and running client");
        Assert(SshRoute.UplinkIssue([wifi,xray with{Online=false}],[home,competing],true)==""&&
            SshRoute.UplinkIssue([wifi,xray],[home,competing with{Network="10.0.0.0/8"}],true)==""&&
            SshRoute.UplinkIssue([wifi,xray],[home,competing with{Index=80}],true)=="",
            "offline, stale and partial routes cannot disable an unrelated SSH choice");
        Assert(SshRoute.UplinkIssue([wifi,vpn with{Kind="wired"}],[home,competing],false)=="multiple",
            "identify multiple physical default routes separately from a VPN");
        const string target="192.168.1.10";
        var selected=SshRoute.Select(target,[wifi],[home,lab]);
        Assert(selected.Index==80&&selected.Source=="192.168.1.70"&&selected.Prefix=="192.168.1.0/24"&&
            selected==SshRoute.Select(target,[wifi,tun],[home,lab,proxy]),"proxy before or after SSH keeps a verified on-link physical route");
        Assert(SshRoute.Select("10.10.12.14",[wifi,tun],[home,lab,proxy]).NextHop==home.Gateway,
            "routed private server uses the real gateway, never the protected default");
        Assert(SshRoute.Select(target,[wifi],[home with{Gateway="192.168.1.65"},lab])!=selected&&
            SshRoute.Select(target,[wifi with{Addresses=["192.168.1.71"]}],[home,lab])!=selected,
            "gateway or local address changes invalidate approval");
        void NoRoute(string host,Adapter[] adapters,RouteInfo[] routes)
        {
            try{SshRoute.Select(host,adapters,routes);}catch(InvalidOperationException){Assert(true,"deny ambiguous, local or redirected SSH destination");return;}
            throw new Exception("unexpected valid SSH path");
        }
        foreach(string host in new[]{"192.168.1.1","192.168.1.8","192.168.1.70"})NoRoute(host,[wifi],[home,lab]);
        NoRoute("192.168.1.127",[wifi],[home,lab with{Network="192.168.1.0/25"}]);
        NoRoute("192.168.1.128",[wifi],[home,lab with{Network="192.168.1.128/25"}]);
        NoRoute(target,[wifi with{Online=false}],[home,lab]);
        NoRoute(target,[wifi with{Addresses=["192.168.1.70","192.168.1.74"]}],[home,lab]);
        NoRoute(target,[wifi,vpn],[home,lab,proxy with{Index=91,Nic=vpn.Id}]);
        NoRoute(target,[wifi,vpn],[home,lab,proxy with{Index=91,Nic=vpn.Id,Network=target+"/32"}]);
        NoRoute(target,[wifi,tun],[home,lab,proxy,proxy with{Network=target+"/32"}]);
        NoRoute(target,[wifi],[lab]);
        NoRoute(target,[wifi],[home,lab,lab]);
        var item=await new MeshManager(new DirectFixture(PairStatus(ssh:true))).Load();
        var waiting=await new MeshManager(new DirectFixture(PairStatus(ssh:true,online:false))).Load();
        Assert(waiting.Ssh is {Issue:"reconnecting",Count:0}&&!waiting.Items.Single().SshTarget,
            "only preserve the SSH lifetime and disable command copy during recovery");
        var page=JsonSerializer.Serialize(item,Data.Json);
        Assert(item.Items.Single().SshTarget&&!page.Contains(PairPeer)&&!page.Contains("deviceId"),"UI excludes stable IDs");
        await SocketControlChecks();
        await LocalPipeChecks();
        await SshInterfaceCheck();
    }
    static async Task SocketControlChecks()
    {
        using var limit=new CancellationTokenSource(10000);
        var ct=limit.Token;
        string name=Data.Id();
        using var server=new NamedPipeServerStream(name,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.CurrentUserOnly|PipeOptions.Asynchronous);
        using var client=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.Asynchronous);
        var connected=server.WaitForConnectionAsync(ct);
        await client.ConnectAsync(ct);await connected;
        long now=10;
        int updates=0;
        var receiver=new Tunnel.SocketRequests(server,()=>now);
        SshGrant? approved=null;
        receiver.Enable(g=>{if(g!=null&&g.Index!=18)return false;updates++;approved=g;return true;});
        var loop=receiver.Listen();
        async Task<bool> Change(SshGrant? request,bool renew=false,bool dns=false)
        {
            var data=renew?BitConverter.GetBytes(Tunnel.RenewSockets):dns?Tunnel.LookupMessage(request):Tunnel.SocketMessage(request);
            await client.WriteAsync(data.AsMemory(0,1),ct);
            await client.WriteAsync(data.AsMemory(1),ct);
            var result=new byte[1];
            await client.ReadExactlyAsync(result,ct);
            return result[0]==6;
        }
        var grant=new SshGrant("10.10.1.5","192.168.80.44",18,[50001,50002]);
        Assert(!await Change(null,true)&&updates==0,"a heartbeat alone cannot open an SSH permit");
        Assert(await Change(grant)&&approved!=null&&approved.Ports.SequenceEqual(grant.Ports),"authenticated supervisor protocol accepts a fragmented exact socket list");
        now+=Tunnel.LeaseMs-1;
        Assert(await Change(null,true)&&updates==1,"an active lease is renewed without any WFP rewrite");
        now+=4;
        Assert(receiver.Intact()&&approved!=null,"an acknowledged renewal keeps the pinned tuple");
        now+=Tunnel.LeaseMs;
        Assert(receiver.Intact()&&approved==null&&updates==2&&!await Change(null,true),"a stalled parent loses the grant and a late heartbeat cannot restore it");
        Assert(await Change(grant),"a fresh request can still establish a new lease");
        Assert(!await Change(grant with{Index=44})&&approved==null,"rejected replacement revokes the previous permit");
        Assert(await Change(grant)&&await Change(null)&&approved==null,"remove all permits without stopping the TUN");
        var lookup=grant with{Lookup=true,Ports=[50011]};
        Invalid(()=>Tunnel.SocketMessage(lookup),"SSH control cannot request DNS");
        Invalid(()=>Tunnel.LookupMessage(grant),"DNS control cannot request SSH");
        Assert(!await Change(lookup,dns:true),"strict profile refuses unregistered lookup requests");
        SshGrant? query=null;
        receiver.EnableLookup(g=>{query=g;return true;});
        Assert(await Change(lookup,dns:true)&&query is {Lookup:true}&&!await Change(null,true)&&
            !await Change(lookup,dns:true),"an active lookup cannot renew or replace itself");
        Assert(await Change(grant)&&approved is {Lookup:false}&&query!=null,"SSH can start independently of a lookup");
        now+=Tunnel.LookupMs;
        Assert(receiver.Intact()&&query==null&&approved!=null,"a stalled DNS request loses its tuple while SSH remains active");
        Assert(await Change(lookup,dns:true)&&await Change(null,dns:true)&&query==null&&approved!=null,"explicit DNS revocation preserves the SSH guard");
        Assert(await Change(lookup,dns:true)&&await Change(null)&&query!=null&&approved==null,"SSH revocation preserves the independent DNS lease");
        receiver.Disable();
        Assert(query==null&&!await Change(lookup,dns:true),"held protection revokes and refuses resolver tuples");
        Assert(!await Change(grant)&&!await Change(null,true)&&approved==null,"late messages cannot restore permits on held protection");
        receiver.Enable(g=>g!=null);
        Assert(await Change(grant),"simulated failed revoke starts with a valid short-lived permit");
        now+=Tunnel.LeaseMs;
        Assert(!receiver.Intact()&&!await Change(null,true)&&!await Change(grant),
            "a failed revocation signals loss of protection and prevents any subsequent permission");
        client.Dispose();
        await loop.WaitAsync(ct);
        using var invalid=new MemoryStream(BitConverter.GetBytes((ushort)513));
        var corrupt=new Tunnel.SocketRequests(invalid);
        bool applied=false;
        corrupt.Enable(g=>{applied=true;return true;});
        await corrupt.Listen().WaitAsync(ct);
        Assert(!corrupt.Intact()&&!applied,"oversized frames cannot be treated as new permits or healthy control traffic");
    }
    static async Task LocalPipeChecks()
    {
        using var timeout=new CancellationTokenSource(10000);
        using var alive=CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        var hub=new SshPipes(Environment.ProcessId,alive,async (s,ct)=>{
            byte[] buf=new byte[5];await s.ReadExactlyAsync(buf,ct);await s.WriteAsync(buf,ct);
            _=await s.ReadAsync(buf,ct);
        });
        async Task<NamedPipeClientStream> Open(byte kind)
        {
            var c=new NamedPipeClientStream(".","CakeNet-Ssh-"+hub.Ticket,PipeDirection.InOut,PipeOptions.Asynchronous);
            await c.ConnectAsync(timeout.Token);
            await c.WriteAsync(new byte[]{kind},timeout.Token);
            return c;
        }
        var answer=new byte[5];
        using(var denied=await Open(2))
            Assert(await denied.ReadAsync(answer,timeout.Token)==0,"data is refused before the private lifetime pipe");
        using var lease=await Open(1);
        Assert(await lease.ReadAsync(answer,timeout.Token)==1&&answer[0]==1,"verified desktop lifetime pipe");
        using var stream=await Open(2);
        Assert(await stream.ReadAsync(answer,timeout.Token)==1&&answer[0]==2,"data stream attaches only after verified broker lease");
        await stream.WriteAsync("hello"u8.ToArray(),timeout.Token);
        await stream.ReadExactlyAsync(answer,timeout.Token);
        Assert(Encoding.ASCII.GetString(answer)=="hello","full duplex local pipe transfer");
        lease.Dispose();
        await hub.Completion.WaitAsync(timeout.Token);
        Assert(alive.IsCancellationRequested&&await stream.ReadAsync(answer,timeout.Token)==0,"closure of the lifetime pipe revokes open SSH streams");
    }
    static async Task SshInterfaceCheck()
    {
        int index=NetworkInterface.LoopbackInterfaceIndex;
        using var listener=new TcpListener(IPAddress.Loopback,0);
        listener.Start();
        using var client=SshRoute.BindSocket(IPAddress.Loopback,index);
        using var timeout=new CancellationTokenSource(5000);
        var accept=listener.AcceptTcpClientAsync(timeout.Token);
        await client.ConnectAsync(listener.LocalEndpoint,timeout.Token);
        using var server=await accept;
        Assert(SshRoute.Pinned(client,index)&&!SshRoute.Pinned(client,index+1)&&client.ExclusiveAddressUse&&client.LocalEndPoint!.Equals(server.Client.RemoteEndPoint),
            "Windows IP_UNICAST_IF and exclusive bind round trip on the loopback adapter only");
    }
}
