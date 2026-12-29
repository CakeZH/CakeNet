using FlowRoute;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;

internal static partial class Checks
{
    static async Task ProtectedMeshChecks(TunnelPlan cleanPlan)
    {
        var network=FixtureNetwork();
        const string local="100.65.2.3",peer="100.77.12.5",absent="100.75.8.6",remote="203.0.113.10";
        var win=new Adapter(ProtectedMesh.WindowsId,"Tailscale","Tailscale Tunnel","vpn",true,67,
            [local,"fd7a:115c:a1e0::43"],["100.100.100.100","fd7a:115c:a1e0::53"]);
        RouteInfo TS(string target)=>new(target,win.Id,win.Index,0,5,"0.0.0.0",true);
        var together=network with{ Adapters=[..network.Adapters,win],Routes=[..network.Routes,
            TS("100.64.0.0/10"),TS(peer+"/32"),TS("fd7a:115c:a1e0::/48"),TS("fe80::/64"),TS("224.0.0.0/4")]};
        var idle=win with {Addresses=["169.254.1.2"],Dns=["fec0:0:0:ffff::1%11","fec0:0:0:ffff::2%11","fec0:0:0:ffff::3%11"]};
        var dormant=network with{Adapters=[..network.Adapters,idle],Routes=[..network.Routes,TS("169.254.0.0/16")]};
        Assert(TunnelPlan.Blocker(dormant)==null&&await ProtectedMesh.Capture(dormant)==null,
            "disconnected Windows Tailscale with a link-local address and scoped placeholder DNS needs no exception");
        Assert(!ProtectedMesh.Intact(null,[idle with{Dns=["fec0:0:0:ffff::4%11"]}],dormant.Routes)&&
            !ProtectedMesh.Intact(null,[idle with{Addresses=["192.168.0.3"]}],dormant.Routes),
            "other scoped DNS and unrelated local assignments still fail closed");
        var state=new MeshSnapshot("running",72,new("win","local","Windows",local,true,false),
            [new("m","personal Mac","macOS",peer,true,true),new("u","no route","Windows",absent,true,false)]);
        var profile=ProtectedMesh.FromSnapshot(win,state,ip=>ip==peer);
        var plan=cleanPlan with {Mesh=profile};
        Assert(TunnelPlan.Blocker(together)==null&&TunnelPlan.Base(together).Kind=="wifi","allow a verified private Windows Tailscale interface alongside one WAN");
        Assert(profile.Peers.SequenceEqual([peer])&&profile.Allows(local,peer)&&!profile.Allows(local,absent)&&!profile.Allows(peer,local),
            "select only same-owner peers with an actual route on the original adapter");
        Assert(TunnelPlan.Blocker(together with{V2Running=true})?.Contains("v2rayN")==true,"a trusted mesh does not suppress a second global proxy conflict");
        foreach(var value in new[]{"0.0.0.0/0","0.0.0.0/1","128.0.0.0/1","::/0","10.0.0.0/8","100.0.0.0/8","1.1.1.1/32","fc00::/7"})
        {
            var altered=together with{Routes=[..together.Routes,TS(value)]};
            Assert(TunnelPlan.Blocker(altered)?.Contains("Tailscale")==true&&!ProtectedMesh.Intact(profile,altered.Adapters,altered.Routes),
                "reject exit, subnet or resolver route with prefix length "+value.Split('/')[1]);
        }
        foreach(var change in new[]{win with{Id="nic:unrelated"},win with{Description="not the driver"},win with{Dns=["9.9.9.9"]},
            win with{Addresses=[local,"100.70.0.5"]}})
            Assert(TunnelPlan.Blocker(together with{Adapters=[..network.Adapters,change]})!=null,"refuse spoofed or ambiguous Tailscale interface");
        Assert(!ProtectedMesh.Intact(profile,[win with {Index=77}],together.Routes)&&
            !ProtectedMesh.Intact(profile,[win with{Addresses=["100.65.2.8"]}],together.Routes)&&
            ProtectedMesh.Intact(profile,network.Adapters,network.Routes),"reject a changed system identity, tolerate disconnection with filters retained");
        Assert(!ProtectedMesh.Intact(profile,[idle with{Id="nic:new",Name="Wi-Fi",Description="Wi-Fi",Kind="wifi"}],network.Routes),
            "never transfer a released interface index to an unrelated adapter");
        bool refused=false;
        try{ProtectedMesh.FromSnapshot(win,state with{UsesExit=true},_=>true);}catch(InvalidOperationException){refused=true;}
        Assert(refused,"refuse an active exit node even before the route table changes");
        foreach(var invalid in new[]{profile with{Index=80},profile with{Local=peer},profile with{Peers=[local]},profile with{Peers=[peer,peer]},
            profile with{Peers=["100.100.100.100"]},profile with{Peers=["1.1.1.1"]},profile with{Peers=["::1"]}})
            Invalid(()=>(plan with {Mesh=invalid}).Build(together),"privileged plan rejects forged IP, peer or interface");
        var config=plan.Build(together);
        var encoded=JsonSerializer.SerializeToUtf8Bytes(plan,Data.Json);
        Assert(JsonSerializer.Deserialize<TunnelPlan>(encoded,Data.Json)!.Build(together)==config,
            "privileged side reconstructs an identical restricted plan");
        var root=JsonNode.Parse(config)!;
        var leak=root["inbounds"]![0]!["settings"]!["autoSystemWfpBlockLeak"]!.AsArray();
        Assert(leak.Count==34&&leak[0]!.ToString()=="dns"&&leak[1]!.ToString()=="[::/0]:all"&&
            !config.Contains("freedom")&&root["routing"]!["rules"]![1]!["outboundTag"]!.ToString()=="deny",
            "Xray strictly protects all but one private peer and retains DNS, IPv6 and stale-route rejection");
        await Engine.CheckConfig(config);
        Assert(true,"actual bundled Xray accepts the combined TUN and Windows Tailscale profile");
        Assert(ProtectedMesh.LeakProtection(null).ToJsonString()=="[\"all\"]"&&
            ProtectedMesh.LeakProtection(profile with{Peers=[]}).ToJsonString()=="[\"all\"]",
            "no change to the maximum Xray guard for tsnet or empty peer set");

        // Validate the exact partition of the entire address space, including
        // non-consecutive neighbors, CGNAT boundaries and total cardinality.
        string[] many=["100.64.0.0","100.64.0.1",peer,"100.77.12.6","100.77.12.7","100.127.255.255"];
        foreach(var selected in new[]{profile.Peers,many,Array.Empty<string>()})
        {
            var ranges=(profile with{Peers=selected}).OutsidePeers().ToArray();
            ulong total=0,prior=0;
            foreach(var (start,bits) in ranges)
            {
                ulong size=1UL<<(32-bits);
                if(start<prior||start%size!=0||selected.Select(ProtectedMesh.Number).Any(p=>p>=start&&p<(ulong)start+size))
                    throw new Exception("incorrect peer complement");
                total+=size;
                prior=start+size;
            }
            Assert(total+(ulong)selected.Length==(1UL<<32),"complete IPv4 filter partition with "+selected.Length+" peers");
        }
        var guard=TrafficGuard.Rules(55,IPAddress.Parse(remote),8443,profile).ToArray();
        var locked=TrafficGuard.Rules().ToArray();
        int masks=0;
        foreach(var f in guard.Where(f=>f.RemoteMask.HasValue))
            TrafficGuard.NativeConditions(f,(p,n)=>{
                var item=Marshal.PtrToStructure<TrafficGuard.Condition>(p+40*((int)n-1));
                var entry=Marshal.PtrToStructure<TrafficGuard.IpMask>((IntPtr)(long)item.Data.Value);
                if(item.Field==TrafficGuard.RemoteAddress&&item.Match==TrafficGuard.Equal&&item.Data.Type==256&&entry.Equals(f.RemoteMask))masks++;
            });
        Assert(masks==66&&Marshal.SizeOf<TrafficGuard.IpMask>()==8,"all WFP host-order IPv4 masks survive native marshaling");
        static bool Denied(TrafficGuard.GuardRule[] set,int nic,string src,string dst,int destPort=6768,int proto=6,bool inbound=false,int localPort=41000,bool loopback=false)
        {
            uint address=ProtectedMesh.Number(dst);
            var packet=new Dictionary<Guid,uint>{
                [TrafficGuard.InterfaceIndex]=(uint)nic,[TrafficGuard.Protocol]=(uint)proto,[TrafficGuard.RemotePort]=(uint)destPort,
                [TrafficGuard.LocalPort]=(uint)localPort,[TrafficGuard.Flags]=loopback?1u:0u,
                [TrafficGuard.LocalAddress]=ProtectedMesh.Number(src),[TrafficGuard.RemoteAddress]=address};
            return set.Any(r=>r.Layer==(inbound?TrafficGuard.InboundV4:TrafficGuard.V4)&&
                (r.ProtocolInterval is not TrafficGuard.Interval range||((ulong)proto>=range.Low.Value&&(ulong)proto<=range.High.Value))&&
                (r.RemoteMask is not TrafficGuard.IpMask mask||mask.Contains(address))&&r.Conditions.All(c=>c.Match switch{
                    TrafficGuard.Equal=>packet[c.Field]==c.Data.Value,TrafficGuard.NotEqual=>packet[c.Field]!=c.Data.Value,
                    TrafficGuard.Less=>packet[c.Field]<c.Data.Value,TrafficGuard.Greater=>packet[c.Field]>c.Data.Value,
                    TrafficGuard.NoneSet=>(packet[c.Field]&c.Data.Value)==0,_=>throw new InvalidDataException()
                }));
        }
        foreach(int proto in new[]{6,17})
        {
            foreach(bool inbound in new[]{false,true})
            {
                bool Trip(int idx,string from,string to,int port=6768)=>Denied(guard,idx,from,to,port,proto,inbound);
                Assert(!Trip(67,local,peer)&&Trip(67,local,absent)&&Trip(67,local,remote)&&Trip(67,local,"100.100.100.100"),
                    "one authorized virtual peer, no unrelated peers or WAN "+proto+" inbound="+inbound);
                Assert(Trip(80,local,peer)&&Trip(67,remote,peer)&&Trip(55,local,peer)&&Trip(80,remote,peer),
                    "no cross-interface delivery, physical address spoof or TUN fallback "+proto+" inbound="+inbound);
                Assert(Trip(67,local,peer,53)&&Trip(67,local,peer,853)&&Denied(guard,67,local,peer,443,proto,inbound,53),
                    "no DNS or encrypted DNS exception on the mesh "+proto+" inbound="+inbound);
            }
            Assert(Denied(locked,67,local,peer,6768,proto)&&Denied(guard,80,"192.168.1.2",remote,443,proto)&&
                !Denied(guard,80,"192.168.1.2",remote,8443,proto)&&!Denied(guard,55,"198.18.254.1",remote,443,proto),
                "keep kill switch and proxy endpoint isolation for protocol "+proto);
        }
        Assert(!Denied(guard,1,"127.0.0.1","127.0.0.1",17668,loopback:true),"keep the local Orca channel available");
        string[] ops=["read","ping","send","rdp","auth","connect","orca-start","orca-stop","orca-address","receive","pause","reject"];
        Assert(ops.All(op=>ProtectedMesh.CanOperate(op,false,true,true,true,false)),"healthy protection supports all embedded operations");
        Assert(ops.All(op=>ProtectedMesh.CanOperate(op,false,true,false,true,false)==(op is "read" or "orca-stop" or "reject" or "pause"))&&
            ops.All(op=>!ProtectedMesh.CanOperate(op,true,false,false,true,true)),"held state allows local cleanup only, transitions fail closed");
        Assert(!ProtectedMesh.CanOperate("source",false,true,true,true,false)&&!ProtectedMesh.CanOperate("connect",false,true,true,false,true)&&
            ProtectedMesh.CanOperate("send",false,true,true,false,true),"installed provider cannot activate an unverified network from protected mode");
    }
}
