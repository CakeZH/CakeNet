using FlowRoute;
using System.IO.Pipes;
using G=FlowRoute.TrafficGuard;
internal static partial class Checks
{
    private static async Task DirectGuardChecks()
    {
        var device=new DirectSocket("192.168.34.5","192.168.34.15",20,49991,48531);
        var web=device with{Target="10.1.2.9",RemotePort=443,LocalPort=49992};
        foreach(var invalid in new[]{device with{RemotePort=22},device with{RemotePort=53},device with{RemotePort=853},device with{RemotePort=1},
            web with{RemotePort=3389},web with{LocalPort=22},web with{Target="8.8.8.8"},web with{Target="127.0.0.1"},web with{Source="::1"},web with{Index=0}})
            Invalid(()=>Tunnel.DirectMessage([invalid]),"reject non-authorized direct IP, NIC or service");
        Invalid(()=>Tunnel.DirectMessage([device,web with{LocalPort=49991}]),"no ambiguous binding across two grants");
        Invalid(()=>Tunnel.DirectMessage([device,device with{Target="10.1.2.3",LocalPort=49992}]),"only one paired endpoint");
        foreach(bool dns in new[]{true,false})
        {
            var covered=new bool[65536];
            foreach(string sel in DirectSocket.TcpExclusions(dns)){
                int[] bounds=sel[4..].Split('-').Select(int.Parse).ToArray();
                for(int i=bounds[0];i<=bounds[1];i++)covered[i]=true;
            }
            Assert(Enumerable.Range(1,65535).All(p=>covered[p]==!(DirectSocket.Destinations.Contains(p)||p==22||p==53&&dns)),
                "exhaustive Xray private TCP protection with independently guarded exceptions");
        }
        var denied=G.DirectDenies(55).ToArray();
        Assert(denied.Length==DirectSocket.Destinations.Length*3&&denied.All(x=>x.Layer==G.V4&&x.RemoteMask!=null&&!x.SshOnly&&!x.CoreOnly),
            "separate transport deny for Xray and other images");
        G.WithImageId(Environment.ProcessPath!,app=>{
            foreach(int port in DirectSocket.Destinations)
            {
                var rules=G.DirectRules(web with{RemotePort=port},55,20,app).ToArray();
                Assert(rules is [{Layer:var ale,SshOnly:true},{Layer:var v4,SshOnly:true},{SshOnly:false}]&&ale==G.ConnectV4&&v4==G.V4,
                    "one ALLOW tuple at each layer and a cross-interface deny");
                foreach(var r in rules.Take(2)){
                    G.NativeConditions(r,(p,count)=>{
                        Assert(G.Definition(r,Guid.Empty,0,count,p).Action==G.SoftPermit&&r.ServicePort==port&&
                            r.Conditions.Single(c=>c.Field==G.RemotePort).Data.Value==(ulong)port,"exact approved port without overriding Windows Firewall");
                        Invalid(()=>G.Definition(r with{ServicePort=22},Guid.Empty,0,count,p),"never widen a direct lease into SSH");
                        Invalid(()=>G.Definition(r with{ServicePort=0},Guid.Empty,0,count,p),"cannot lose service restriction");
                    });
                }
            }
        });
        using var limit=new CancellationTokenSource(10000);
        var ct=limit.Token;
        var name=Data.Id();
        using var server=new NamedPipeServerStream(name,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.CurrentUserOnly|PipeOptions.Asynchronous);
        using var client=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.Asynchronous);
        var connected=server.WaitForConnectionAsync(ct);
        await client.ConnectAsync(ct);await connected;
        long now=10;
        var receiver=new Tunnel.SocketRequests(server,()=>now);
        var loop=receiver.Listen();
        async Task<bool> Call(byte[] bytes)
        {
            foreach(byte b in bytes)await client.WriteAsync(new[]{b},ct);
            byte[] ack=new byte[1];await client.ReadExactlyAsync(ack,ct);
            return ack[0]==6;
        }
        var renew=BitConverter.GetBytes(Tunnel.RenewDirect);
        var ssh=new SshGrant(web.Target,web.Source,20,[49993]);
        DirectSocket[] live=[];SshGrant? active=null;

        Assert(!await Call(Tunnel.DirectMessage([device]))&&!await Call(renew),"a strict supervisor has no direct socket callback");
        var lookup=new SshGrant("192.168.34.1",web.Source,20,[49994],Lookup:true);
        Assert(!await Call(Tunnel.SocketMessage(ssh))&&!await Call(Tunnel.LookupMessage(lookup)),"strict supervisor refuses SSH and LAN queries");
        SshGrant? query=null;
        receiver.Enable(g=>{active=g;return true;});
        receiver.EnableLookup(g=>{query=g;return true;});
        receiver.EnableDirect(grants=>{live=grants;return true;});
        Assert(await Call(Tunnel.SocketMessage(ssh))&&await Call(Tunnel.DirectMessage([device,web]))&&live.Length==2&&active!=null,
            "one direct pair, a site and SSH live together");
        Assert(await Call(Tunnel.LookupMessage(lookup))&&query is {Lookup:true}&&query.Ports.SequenceEqual(lookup.Ports)&&active!=null&&live.Length==2,
            "isolated LAN query coexists with web, SSH and peer sockets");
        Assert(await Call(Tunnel.LookupMessage(null))&&query==null&&active!=null&&live.Length==2,"query revoke does not replace any direct grant");
        Assert(await Call(Tunnel.DirectMessage([device]))&&live.Single()==device&&active!=null,"site revocation preserves the pair and SSH");
        now+=Tunnel.LeaseMs-1;
        Assert(await Call(renew),"refresh only the direct table");
        now+=5;
        Assert(receiver.Intact()&&active==null&&live.Single()==device,"SSH expiry does not affect device connection");
        now+=Tunnel.LeaseMs;
        Assert(receiver.Intact()&&live.Length==0&&!await Call(renew),"expired socket cannot be restored by a late heartbeat");
        Assert(await Call(Tunnel.DirectMessage([device,web])),"new user-approved connections remain possible");
        receiver.Disable();
        Assert(live.Length==0&&!await Call(renew)&&!await Call(Tunnel.DirectMessage([web])),"hold revokes and freezes every grant");
        client.Dispose();await loop.WaitAsync(ct);
    }
}
