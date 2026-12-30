using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using FlowRoute;

internal static partial class Checks
{
    static async Task SshDnsChecks()
    {
        const string host="login.company.test";
        const ushort id=0xaace;
        const string answer="10.4.12.56";
        var request=SshDnsWire.Request(host,id);
        Assert(request.SequenceEqual(new byte[]{0,36,0xaa,0xce,1,0,0,1,0,0,0,0,0,0,5,
            (byte)'l',(byte)'o',(byte)'g',(byte)'i',(byte)'n',7,(byte)'c',(byte)'o',(byte)'m',(byte)'p',(byte)'a',(byte)'n',(byte)'y',
            4,(byte)'t',(byte)'e',(byte)'s',(byte)'t',0,0,1,0,1}),"wire query is exactly one IN A question with a TCP length prefix");
        Invalid(()=>SshDnsWire.Request("test.local",1),"no multicast hostname in the resolver");
        Invalid(()=>SshDnsWire.Request("10.2.3.4",1),"no literal addresses in DNS queries");
        Invalid(()=>SshDnsWire.Request("user@login.company.test",1),"no username can enter DNS");
        static byte[] Record(int pos,byte kind,params byte[] value)=>
            [0xc0,(byte)pos,0,kind,0,1,0,0,0,30,0,(byte)value.Length,..value];
        byte[] resource=Record(12,1,10,4,12,56);
        byte[] Response(params byte[][] records)
        {
            var data=request[2..];
            data[2]=0x81;data[3]=0x80;data[7]=(byte)records.Length;
            return [..data,..records.SelectMany(b=>b)];
        }
        var valid=Response(resource);
        Assert(SshDnsWire.Answer(valid,host,id)==answer&&SshDnsWire.Answer(Response(resource,resource),host,id)==answer,
            "accept a unique private A answer and duplicate records");
        // NS RDATA begins at byte 64, and the additional record owner
        // points there. Its address must not compete with the answer.
        byte[] withGlue=[..valid,..Record(18,2,2,110,115,0xc0,18),..Record(64,1,203,0,113,9)];
        withGlue[9]=1;withGlue[11]=1;
        Assert(SshDnsWire.Answer(withGlue,host,id)==answer,"compressed NS glue is safely skipped, never selected");
        var alias=Record(12,5,3,119,119,119,0xc0,18);
        var compressed=Response(alias,Record(48,1,10,4,12,56));
        Assert(SshDnsWire.Answer(compressed,host,id)==answer,"compressed private alias chain must end in this reply");
        static byte[] Edit(byte[] input,int pos,byte value){var copy=input.ToArray();copy[pos]=value;return copy;}
        foreach(var bad in new byte[][]{
            Edit(valid,1,0),Edit(valid,2,1),Edit(valid,2,0x83),Edit(valid,2,0x89),Edit(valid,3,0x83),
            Edit(valid,5,2),Edit(valid,7,99),Edit(valid,13,0),Edit(valid,33,28),Edit(valid,35,2),
            Edit(valid,37,36),Edit(valid,37,255),Edit(valid,37,14),Edit(valid,36,0x80),Edit(valid,47,255),
            Response(Record(12,1,1,1,1,1)),Response(Record(12,1,127,0,0,1)),Response(Record(12,1,198,19,0,1)),
            Response(Record(18,1,10,0,2,1)),Response(Record(12,28,10,1,2,3)),Response(Record(12,5,0xc0,12)),
            Response(alias),Response(alias,resource),Response(resource,Record(12,1,10,4,12,57)),
            Response(resource,Record(12,1,203,0,113,2)),Edit(Edit(compressed,7,1),11,1),
            [..valid,0],new byte[SshDnsWire.MaxReply+1],withGlue[..^1],Edit(withGlue,70,255)
        })Invalid(()=>SshDnsWire.Answer(bad,host,id),"malformed, unrelated, unsafe and ambiguous DNS replies are rejected");
        bool cuts=true;
        for(int n=0;n<compressed.Length;n++)
        {
            try{_ = SshDnsWire.Answer(compressed[..n],host,id);cuts=false;}
            catch(InvalidDataException){ }
        }
        Assert(cuts,"every truncation of the compressed two-record reply fails closed");
        // A TCP simulation confined to the loopback adapter. No OS resolver,
        // administrative permissions, external DNS or production profile.
        using(var server=new TcpListener(IPAddress.Loopback,0))
        using(var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(5)))
        using(var client=new TcpClient(AddressFamily.InterNetwork))
        {
            server.Start();
            var ct=deadline.Token;
            await client.ConnectAsync(IPAddress.Loopback,((IPEndPoint)server.LocalEndpoint).Port,ct);
            using var peer=await server.AcceptTcpClientAsync(ct);
            var lookup=SshDnsWire.Exchange(client.GetStream(),host,ct);
            var input=new byte[request.Length];
            var channel=peer.GetStream();
            await channel.ReadExactlyAsync(input,ct);
            Assert(input[..2].SequenceEqual(request[..2])&&input[4..].SequenceEqual(request[4..]),
                "resolver TCP stream carries only the approved hostname and DNS framing");
            byte[] packet=[0,(byte)valid.Length,input[2],input[3],..valid[2..]];
            foreach(var piece in packet.Chunk(3))await channel.WriteAsync(piece,ct);
            Assert(await lookup==answer,"fragmented DNS TCP records reassemble on loopback");
        }
        await ResolverPolicyChecks();
    }
    static async Task ResolverPolicyChecks()
    {
        const string a="10.2.3.5",b="10.2.3.6",source="192.168.1.47";
        var net=FixtureNetwork();
        var wifi=net.Adapters[0] with{Addresses=[source],Dns=["::1","1.1.1.1",source,a,a,b,"10.2.3.7"]};
        net=net with{Adapters=[wifi]};
        var candidates=SshLanDns.Paths(net.Adapters,net.Routes);
        Assert(candidates.Select(x=>x.Target).SequenceEqual(new[]{a,b}),"only the first two distinct physical private DNS addresses are eligible");
        Assert(SshLanDns.Addresses(wifi with{Online=false}).Length==0&&SshLanDns.Addresses(wifi with{Kind="vpn"}).Length==0&&
            SshLanDns.Addresses(wifi with{Dns=["1.1.1.1","100.100.100.100","::1","198.19.0.4",source]}).Length==0,
            "no public, mesh, loopback, self, VPN or synthetic resolver");
        var grant=new SshGrant(a,source,wifi.Index,[51414],true);
        Assert(SshLanDns.Verify(grant,net,candidates)==candidates[0],"supervisor matches current and original DNS on the same NIC and route");
        void Rejected(Action action)
        {
            try{action();}
            catch(InvalidOperationException){Assert(true,"stale or unauthorised resolver path denied");return;}
            throw new Exception("accepted an altered resolver path");
        }
        Rejected(()=>SshLanDns.Verify(grant with{Target="10.2.3.7"},net,candidates));
        Rejected(()=>SshLanDns.Verify(grant with{Lookup=false},net,candidates));
        Rejected(()=>SshLanDns.Verify(grant with{Source="192.168.1.48"},net,candidates));
        Rejected(()=>SshLanDns.Verify(grant,net,[]));
        Rejected(()=>SshLanDns.Verify(grant,net,[candidates[0] with{DefaultGateway="192.168.2.1"}]));
        Rejected(()=>SshLanDns.Verify(grant,net,[candidates[0] with{Nic="other"}]));
        Rejected(()=>SshRoute.Select(a,net.Adapters,net.Routes));
        Rejected(()=>SshRoute.Resolver("10.2.3.4",net.Adapters,net.Routes));
        var vpn=new Adapter("vpn","Second adapter","","vpn",true,24,["10.11.12.13"],[]);
        var diverted=SshLanDns.Paths([wifi,vpn],[..net.Routes,new("10.0.0.0/8","vpn",24,1,1,"10.11.12.1",false)]);
        Assert(diverted.Length==0,"no DNS when a different VPN owns the route");
        var tun=vpn with{Name=TunnelPlan.Name};
        Assert(SshLanDns.Paths([wifi,tun],[..net.Routes,new("0.0.0.0/0","vpn",24,1,1,"0.0.0.0",false)])
            .SequenceEqual(candidates),"our TUN default does not replace physical DNS routes");
        foreach(var addresses in new string[][]{[a],[a,b],[a,"192.168.1.1"],["172.16.0.1","172.31.255.254"]})
        {
            var physical=wifi with{Dns=addresses};
            var list=ProtectedMesh.LeakProtection(physical);
            Assert(LeakCoverage(list),"a private resolver cannot create a strict-mode exception");
            VerifyDnsCoverage(ProtectedMesh.LeakProtection(physical,true),addresses);
        }
        Assert(LeakCoverage(ProtectedMesh.LeakProtection(wifi with{Dns=["1.1.1.1"]})),
            "unmodified static DNS guard without a private resolver");
        var node=new NodeSpec("vless","edge.example",443,"10000000-0000-4000-8000-100000000001",Security:"tls",Network:"ws");
        var plan=new TunnelPlan(new(node,null,null),"203.0.113.1",[]);
        foreach(var current in new[]{plan,plan with{Packs=[]},plan with{Packs=[],LocalLink=true}})
        {
            string config=current.Build(net);
            var root=JsonNode.Parse(config)!;
            Assert(root["dns"]!["servers"]![0]!.ToString()==TunnelPlan.DnsUrl&&root["dns"]!["disableFallback"]!.GetValue<bool>(),
                "ordinary DNS still uses protected DoH with no public fallback");
            var leak=root["inbounds"]![0]!["settings"]!["autoSystemWfpBlockLeak"]!.AsArray();
            if(current.LocalLink)VerifyDnsCoverage(leak,[a,b]);
            else Assert(LeakCoverage(leak),"all sockets including private DNS denied when link is off");
            await Engine.CheckConfig(config);
            Assert(true,"bundled Xray parses the scoped DNS guard without opening a TUN");
        }
    }
    static void VerifyDnsCoverage(JsonArray list,string[] hosts)
    {
        var entries=list.Select(x=>x!.ToString()).ToList();
        Assert(entries.Remove("windnsclient")&&entries.Remove("853")&&entries.Remove("udp/53"),
            "system DNS Client, UDP/53 and port 853 remain fully guarded");
        List<(ulong Start,ulong End)> parts=hosts.Select(s=>((ulong)ProtectedMesh.Number(s),(ulong)ProtectedMesh.Number(s)+1)).ToList();
        foreach(string filter in entries.Where(x=>x.EndsWith(":tcp/53")).ToArray())
        {
            var prefix=Targets.Network(filter[..^7]);
            ulong lo=ProtectedMesh.Number(prefix.Address.ToString());
            parts.Add((lo,lo+(1UL<<(32-prefix.Length))));
            entries.Remove(filter);
        }
        ulong next=0;
        foreach(var part in parts.OrderBy(p=>p.Start))
        {
            if(part.Start!=next||part.End<=part.Start)throw new Exception("DNS protection gap or overlap");
            next=part.End;
        }
        Assert(next==1UL<<32,"DNS TCP partition covers every IPv4 address except the exact supervised resolvers");
        foreach(var net in SshRoute.PrivateBlocks)
        {
            bool resolver=hosts.Any(s=>net.Contains(IPAddress.Parse(s)));
            var ports=DirectSocket.TcpExclusions(resolver);
            Assert(ports.All(p=>entries.Remove(net.Text+":"+p)),"direct guard scopes only acknowledged private TCP destinations");
            entries.Add(net.Text+":tcp/1-21");
            if(resolver){entries.Add(net.Text+":tcp/23-52");entries.Add(net.Text+":tcp/54-65535");}
            else entries.Add(net.Text+":tcp/23-65535");
        }
        foreach(var block in SshRoute.PrivateBlocks.Where(b=>hosts.Any(ip=>b.Contains(IPAddress.Parse(ip)))))
        {
            Assert(entries.Remove(block.Text+":tcp/23-52")&&entries.Remove(block.Text+":tcp/54-65535"),
                "all other private ports except SSH remain blocked at the core");
            entries.Add(block.Text+":tcp/23-65535");
        }
        entries.Add("dns");
        Assert(LeakCoverage(new JsonArray(entries.Select(x=>(JsonNode?)x).ToArray()),delegated:true),
            "all original private, peer, IPv6 and default denies are accounted for");
    }
}
