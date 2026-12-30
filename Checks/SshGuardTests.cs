using FlowRoute;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using G=FlowRoute.TrafficGuard;

internal static partial class Checks
{
    // Verify the full 2^32 address partition instead of sampling a handful of
    // public IPs. Every non-delegated IPv4 range must retain an Xray :all deny.
    static bool LeakCoverage(JsonNode? settings, bool delegated=false)
    {
        if(settings is not JsonArray array)return false;
        var values=array.Select(x=>x!.ToString()).ToList();
        if(!values.Remove("dns")||!values.Remove("[::/0]:all"))return false;
        if(!delegated)return values is ["0.0.0.0/0:all"];
        List<(ulong Start,ulong End)> ranges=[];
        void Add(string network)
        {
            var block=Targets.Network(network);
            ulong start=ProtectedMesh.Number(block.Address.ToString());
            ranges.Add((start,start+(1UL<<(32-block.Length))));
        }
        foreach(var raw in new[]{"10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"})
        {
            foreach(string suffix in new[]{"udp","icmp","tcp/1-21","tcp/23-65535"})
                if(!values.Remove(raw+":"+suffix))return false;
            Add(raw);
        }
        foreach(string raw in values)
        {
            if(!raw.EndsWith(":all",StringComparison.Ordinal))return false;
            Add(raw[..^4]);
        }
        ulong last=0;
        foreach(var (start,end) in ranges.OrderBy(r=>r.Start))
        {
            if(last!=start||end<=start)return false;
            last=end;
        }
        return last==(1UL<<32);
    }

    static void SshGuardCases()
    {
        var grant=new SshGrant("10.42.90.7","192.168.20.13",80,[54001,54002]);
        foreach(var bad in new[]{grant with{Target="127.0.0.1"},grant with{Target="::1"},grant with{Source="0.0.0.0"},
            grant with{Source="100.100.100.100"},grant with{Source="198.18.254.1"},grant with{Source="198.19.99.1"},
            grant with{Source=grant.Target},grant with{Target="198.51.100.200"},grant with{Index=0},grant with{Ports=[]},
            grant with{Ports=[443]},grant with{Ports=[54001,54001]},grant with{Ports=[65536]},grant with{Ports=[1111,2222,3333,4444,5555,6666,7777]}})
            Invalid(()=>Tunnel.SocketMessage(bad),"reject invalid or excessively broad SSH grant");
        // Simulate the supervisor's per-connection delta without installing any
        // WFP rules on the machine running the tests.
        var first=G.SocketChanges([],grant);
        var keep=G.SocketChanges(first.Add,grant with{Ports=[54002,54001]});
        Assert(first.Remove.Length==0&&first.Add.Length==2&&keep.Remove.Length+keep.Add.Length==0,
            "a repeated grant, including a reordering, does not touch any active filters");
        var delta=G.SocketChanges(first.Add,grant with{Ports=[54002,54321]});
        Assert(delta.Remove is [{Port:54001}]&&delta.Add is [{Port:54321}]&&
               delta.Add[0].Single().Matches(new(grant.Target,"lan",grant.Index,grant.Source,"192.168.20.1","10.42.0.0/16","192.168.20.1")),
            "preserve a concurrent SSH connection as another opens and closes");
        foreach(var changed in new[]{grant with{Target="10.42.90.8"},grant with{Source="192.168.20.14"},grant with{Index=81}})
        {
            var replaced=G.SocketChanges(first.Add,changed);
            Assert(replaced.Remove.Length==2&&replaced.Add.Length==2,"a socket binding is pinned to both IPs and the interface");
        }
        var lookup=G.SocketChanges(first.Add,grant with{Lookup=true,Ports=[54001]});
        Assert(lookup.Remove.Length==2&&lookup.Add is [{Lookup:true}]&&G.SocketChanges(first.Add,null).Remove.Length==2,
            "never reuse an SSH permit for DNS and revoke all on stop");
        Invalid(()=>G.SocketChanges(first.Add,grant with{Ports=[54001,54001]}),"validate full request before computing an incremental diff");
        Assert(LeakCoverage(ProtectedMesh.LeakProtection(null)),"no private carve-out with device sharing disabled");
        Assert(G.PrivateDenies(55).Count()==6&&G.PrivateDenies(0).Count()==6,"explicit default deny at connect and receive layers");
        G.WithImageId(Environment.ProcessPath!,id=>{
            Invalid(()=>G.SshSocketRules(grant,80,80,id).ToArray(),"no LAN permit on the TUN itself");
            Invalid(()=>G.SshSocketRules(grant,55,81,id).ToArray(),"cannot select an unrelated network");
            Invalid(()=>G.SshSocketRules(grant,55,80,IntPtr.Zero).ToArray(),"no empty process identity");
            var permit=G.SshSocketRules(grant,55,80,id).ToArray();
            var permits=permit.Where(r=>r.SshOnly).ToArray();
            Assert(permits.Length==4&&permits.Count(r=>r.Layer==G.ConnectV4)==2&&permits.Count(r=>r.Layer==G.V4)==2,
                "only two narrow outbound permits per active SSH socket");
            foreach(var rule in permits)
            {
                G.NativeConditions(rule,(p,n)=>{
                    var f=G.Definition(rule,Guid.Empty,0,n,p);
                    Assert(f.Action==G.SoftPermit&&f.Weight.Value==15&&f.Weight.Type==G.U8&&f.Count==(rule.Layer==G.ConnectV4?7:6),
                        "SSH uses a soft permit at ALE or outbound transport, no hard override");
                });
                var reduced=rule with{Conditions=rule.Conditions[..^1]};
                Invalid(()=>G.Definition(reduced,Guid.Empty,0,(uint)reduced.Conditions.Length,0),"a partial permit cannot reach the WFP engine");
            }
            var baseRules=G.PrivateDenies(55).ToArray();
            foreach(var deny in baseRules)
                G.NativeConditions(deny,(p,n)=>{
                    var f=G.Definition(deny,Guid.Empty,0,n,p);
                    var last=Marshal.PtrToStructure<G.Condition>(p+40*((int)n-1));
                    Assert(f.Action==G.Block&&last.Field==G.RemoteAddress&&last.Data.Type==G.V4MaskType,"private deny has SDK-compatible remote mask");
                });
            bool Match(G.GuardRule r,int nic=80,int port=54001,int remotePort=22,string source="192.168.20.13",string dest="10.42.90.7",bool otherApp=false,int proto=6)
            {
                var fields=new Dictionary<Guid,ulong>{{G.AppId,otherApp?1UL:(ulong)id.ToInt64()},{G.Flags,0},{G.InterfaceIndex,(uint)nic},
                    {G.Protocol,(uint)proto},{G.LocalPort,(uint)port},{G.RemotePort,(uint)remotePort},{G.RemoteAddress,ProtectedMesh.Number(dest)},{G.LocalAddress,ProtectedMesh.Number(source)}};
                return (r.RemoteMask==null||r.RemoteMask.Value.Contains(ProtectedMesh.Number(dest)))&&r.Conditions.All(c=>c.Match switch
                {
                    G.Equal=>fields[c.Field]==c.Data.Value,G.NotEqual=>fields[c.Field]!=c.Data.Value,G.NoneSet=>(fields[c.Field]&c.Data.Value)==0,
                    _=>throw new InvalidDataException()
                });
            }
            Assert(Enumerable.Range(0,256).All(proto=>baseRules.Count(r=>Match(r,proto:proto,remotePort:0))==(proto==17?0:2)),
                "supplementary ALE guards cover all private non-UDP protocols in both directions including TCP/0");
            var ale=permits.Where(r=>r.Layer==G.ConnectV4).ToArray();
            Assert(ale.Count(r=>Match(r))==1&&ale.Count(r=>Match(r,port:54002))==1&&!ale.Any(r=>
                Match(r,otherApp:true)||Match(r,port:54003)||Match(r,proto:17)||Match(r,nic:55)||Match(r,nic:81)||
                Match(r,source:"192.168.20.14")||Match(r,dest:"10.42.90.8")||Match(r,remotePort:2222)||Match(r,remotePort:53)),
                "one application, exact reserved ports, target, physical NIC and source only");
            var lookup=grant with{Lookup=true,Ports=[54001]};
            var nic=new Adapter("id","WiFi","","wifi",true,80,[grant.Source],[grant.Target]);
            Invalid(()=>Tunnel.SocketMessage(grant with{Lookup=true}),"only one DNS socket at a time");
            Invalid(()=>G.SshSocketRules(lookup,55,80,id).ToArray(),"no DNS permit without a startup resolver");
            Invalid(()=>G.SshSocketRules(lookup,55,80,id,nic with{Dns=["10.42.90.1"]}).ToArray(),"no other server can receive a DNS grant");
            var queryRules=G.SshSocketRules(lookup,55,80,id,nic).ToArray();
            var query=queryRules.Single(r=>r.Layer==G.ConnectV4);
            Assert(queryRules.Count(r=>r.LookupOnly)==2&&Match(query,remotePort:53)&&!Match(query)&&
                !Match(query,remotePort:53,otherApp:true)&&!Match(query,remotePort:53,port:54002)&&
                !Match(query,remotePort:53,nic:55)&&!Match(query,remotePort:53,proto:17)&&
                !Match(query,remotePort:53,dest:"10.42.90.8")&&!Match(query,remotePort:853),
                "DNS is confined to the desktop, bound port, current adapter and single TCP resolver");
            foreach(var rule in queryRules.Where(r=>r.LookupOnly))
                G.NativeConditions(rule,(p,n)=>{
                    var f=G.Definition(rule,Guid.Empty,0,n,p);
                    Assert(f.Action==G.SoftPermit&&f.Weight.Value==15,"lookup is only a soft permit within the application guard");
                    Invalid(()=>G.Definition(rule with{LookupOnly=false},Guid.Empty,0,n,p),"an SSH grant cannot be used as DNS");
                    Invalid(()=>G.Definition(rule with{SshOnly=false},Guid.Empty,0,n,p),"no unscoped resolver grants");
                });
            Assert(permit.Any(r=>!r.SshOnly&&Match(r,nic:55))&&permit.Any(r=>!r.SshOnly&&Match(r,nic:81)),
                "reject movement of an approved connection into the TUN or another adapter");
            foreach(var host in new[]{"10.0.0.1","172.16.0.1","172.31.255.254","192.168.1.1"})
                Assert(baseRules.Count(r=>Match(r,dest:host))==2&&!baseRules.Any(r=>Match(r,dest:host,nic:55))&&
                    G.PrivateDenies(0).Count(r=>Match(r,dest:host,nic:55))==2,"closed and locked profiles deny private SSH independently of Xray");
        });
    }
}
