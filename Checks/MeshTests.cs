using FlowRoute;
using System.Text.Json;
internal static partial class Checks
{
    private static string PairSelf=>new('a',64);
    private static string PairPeer=>new('b',64);
    private const string SiteKey="ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private sealed class DirectFixture(MeshSnapshot snapshot):IMeshClient
    {
        public MeshSnapshot Current=snapshot;
        public Task<MeshSnapshot> Read()=>Task.FromResult(Current);
        public Task<MeshPing> Ping(string key)=>Task.FromResult(new MeshPing("direct",15));
    }
    private static MeshSnapshot PairStatus(bool ssh=false,bool orca=false,bool online=true,string? other=null,string origin="https://wiki.example.test",
        string siteId=SiteKey,string route="direct",string address="192.168.12.45",string relay="off")
    {
        var data=JsonSerializer.SerializeToElement(new{self=PairSelf,peer=other??PairPeer,paired=true,connecting=true,address,relay,
            view=new{route=online?route:"",ms=15,local=Array.Empty<object>(),remote=new[]{new{kind="web",id=siteId,origin}}},
            windows=Array.Empty<string>(),macWaiting=false,ssh=ssh?new{active=true,count=2,issue=""}:null,
            orca=orca?new{active=true,shared=true,ready=true,fromMac=true,toMac=true,issue=""}:null},Data.Json);
        return MeshSnapshot.Native(data);
    }
    static void TransferChecks()
    {
        var data=TransferFixture();
        byte[] packet=LibraryBroker.Encode(data);
        try
        {
            using var doc=JsonDocument.Parse(packet);
            var book=doc.RootElement;
            var g=book.GetProperty("groups")[0];
            var n=book.GetProperty("nodes")[0];
            Assert(book.EnumerateObject().Select(k=>k.Name).Order().SequenceEqual(["groups","nodes","version"])&&
                book.GetProperty("version").GetInt32()==1&&book.GetProperty("nodes").GetArrayLength()==171&&
                book.GetProperty("groups").GetArrayLength()==2,"transfer has an explicit version and bounded node and group arrays");
            Assert(g.GetProperty("viaNode").GetBoolean()&&!g.TryGetProperty("hours",out _)&&
                !g.TryGetProperty("attempt",out _)&&!g.TryGetProperty("error",out _)&&
                !n.TryGetProperty("sourceKey",out _)&&!System.Text.Encoding.UTF8.GetString(packet).Contains("not-exported"),
                "transfer excludes scheduled updates and import or diagnostic metadata");
            Assert(n.GetProperty("favorite").GetBoolean()&&n.GetProperty("alias").GetString()=="自用别名"&&
                n.GetProperty("spec").GetProperty("secret").GetString()=="fixture-value-1"&&
                book.GetProperty("groups")[1].GetProperty("previous").GetString()==n.GetProperty("id").GetString(),
                "only the private packet carries credentials, links and aliases");
        }
        finally{System.Security.Cryptography.CryptographicOperations.ZeroMemory(packet);}
        static TransferProgress? Read(string phase,int count=1,string id=SiteKey)=>
            TransferProgress.Read(JsonSerializer.SerializeToElement(new{
                transfer=new{id,phase,seconds=50,nodes=1,groups=1,feeds=1,added=count,newGroups=1,newFeeds=1,
                    url="https://unused.example.test/list",secret="not-exported"}},Data.Json));
        var progress=Read("waiting");
        Assert(progress is {Phase:"waiting",Active:true}&&Read("done") is {Active:false,Added:1}&&
            !JsonSerializer.Serialize(progress).Contains("not-exported"),
            "transfer status exposes only local progress and scoped counts");
        Invalid(()=>Read("unknown"),"status rejects untrusted phase text");
        Invalid(()=>Read("done",2),"receipt cannot exceed the offered size");
        Invalid(()=>Read("waiting",id:"previous-id"),"transfer controls require an explicit ephemeral request");
    }
    static async Task MeshTests()
    {
        TransferChecks();
        var state=PairStatus();
        var client=new DirectFixture(state);
        var manager=new MeshManager(client);
        var page=await manager.Load();
        string selected=page.Items.Single().Key;
        Assert(page.State=="running"&&page.Items is [{Online:true,Routed:true}]&&page.RemoteSites is [{Origin:"https://wiki.example.test"}],
            "one paired Mac and one scoped website");
        Assert((await manager.Test(selected))==new MeshPing("direct",15),"direct authenticated roundtrip latency");
        async Task Rejected(string test)
        {
            try{await manager.Verify(selected);}
            catch(InvalidOperationException){Assert(true,test);return;}
            throw new Exception(test);
        }
        client.Current=PairStatus(other:new string('c',64));await Rejected("reselection required on key change");
        client.Current=PairStatus(online:false);await Rejected("no action on stale offline status");
        client.Current=PairStatus(address:"10.2.3.9");await Rejected("reselection required after endpoint change");
        client.Current=state;await manager.Load();await Rejected("selection expires on refresh");
        Invalid(()=>PairStatus(other:PairSelf),"device may never grant access to itself");
        Invalid(()=>PairStatus(other:"abc"),"require a full SHA-256 peer identifier");
        Invalid(()=>PairStatus(route:"relay"),"unrecognized relay types denied");
        Invalid(()=>PairStatus(route:"zrok"),"unconfigured relay denied");
        Assert(PairStatus(route:"zrok",relay:"connected") is {Connected:true,Route:"zrok",RemoteSites.Length:1},"zrok relay keeps authorized site");
        Invalid(()=>PairStatus(siteId:"../../bad"),"malformed site token");
        Assert(PairStatus(origin:"https://127.0.0.1").RemoteSites.Length==0,"ignore unapproved loopback site");
        Assert(PairStatus(online:false).RemoteSites.Length==0,"do not reopen sites from a stale inventory");
        foreach(string raw in new[]{"http://localhost","http://127.0.0.1:8080","https://100.70.1.3","https://169.254.169.254","https://1.1.1.1",
            "http://intra.test:22","http://intra.test:48531","https://me@intra.test","https://intra.test:444","https://*.test",
            "https://intra.test/a","https://intra.test?s","https://intra.test#hello","javascript:alert(1)","http://192.168.1.1:53","http://[::1]",
            "http://2130706433","https://x.localhost","http://10.0.0.0","https://10.3.2.255","http://example.test:","https://x.example:0443"})
            Invalid(()=>IntranetSite.Parse(raw),"refuse unsupported intranet input");
        var site=IntranetSite.Parse("https://Wiki.Example.Test:8443/");
        Assert(site.Origin=="https://wiki.example.test:8443"&&site.Permits("10.0.5.1")&&!site.Permits("1.2.3.4"),"normalize host without resolving it");
        Assert(IntranetWindow.Allowed(site,site.Origin+"/login")&&IntranetWindow.Allowed(site,"wss://wiki.example.test:8443/sock")&&
            !IntranetWindow.Allowed(site,"https://wiki.example.test/login")&&!IntranetWindow.Allowed(site,"https://wiki.example.test.attacker.test:8443/")&&
            !IntranetWindow.Allowed(site,"file:///C:/")&&!IntranetWindow.Allowed(site,"https://me@wiki.example.test:8443/"),"isolated window requires same authority");
        var args=IntranetWindow.Arguments(40111);
        Assert(args.Contains("127.0.0.1:40111")&&args.Contains("<-loopback>")&&!args.Contains("ignore-certificate")&&
            !args.Contains("disable-web-security"),"one local entry with normal browser TLS verification");
        Invalid(()=>IntranetWindow.Arguments(22),"never point browser at a privileged port");
        await DirectGuardChecks();
        const string local="100.70.8.1",machine="100.70.8.2";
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
    }
}
