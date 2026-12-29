using FlowRoute;
using System.Text.Json.Nodes;
using System.Text.Json;
internal static partial class Checks
{
    static async Task CheckLocalImport()
    {
        var path=V2Database.FromConfig(Profiles.FindV2Config());
        var snap=V2Database.Read(path);
        var items=snap.Groups.SelectMany(g=>g.Nodes).ToArray();
        Console.WriteLine($"Read only: groups={snap.Groups.Count}, HTTPS feeds={snap.Groups.Count(g=>g.Url!="")}, nodes={items.Length}, skipped={snap.Skipped}");
        foreach(var group in items.GroupBy(x=>new { x.Spec.Protocol, x.Spec.Network }))
        {
            var records=new JsonArray();
            int i=0;
            foreach(var entry in group)records.Add(entry.Spec.Outbound("t"+i++));
            var json=new JsonObject{["outbounds"]=records,["log"]=new JsonObject{["loglevel"]="none"}};
            await Engine.CheckConfig(json.ToJsonString());
            Assert(true,$"Xray config validation {group.Key.Protocol}/{group.Key.Network}, count {i}");
        }
        Assert(File.Exists(Data.FileName("library.v2")),"encrypted library exists");
        var vault=new Catalog();
        Assert(vault.Warning==""&&vault.Book.Items.Count==items.Length,"independent DPAPI reopen and count");
        var probe=new LatencyProbe();
        int tested=0;
        foreach(var group in vault.Targets.Chunk(LatencyProbe.GroupSize))
        {
            // -test parses the generated config only. No listeners or remote requests.
            await Engine.CheckConfig(probe.Build(group,Enumerable.Range(32000,group.Length).ToArray()));
            tested+=group.Length;
        }
        Assert(tested==items.Length,$"offline Xray validation of all {tested} batch probe routes");
        Assert(vault.Book.Groups.Count==snap.Groups.Count&&vault.Book.Groups.All(g=>g.Hours==0&&g.Attempt==null),"groups preserved with no automatic fetching");
        Assert(vault.Book.Groups.Count(g=>g.Url!="")==snap.Groups.Count(g=>g.Url!=""),"subscription address count");
        Assert(vault.Book.Items.All(n=>items.Any(i=>i.SourceKey==n.SourceKey&&i.Spec==n.Spec)),"every node matches original");
        foreach(var original in snap.Groups)
        {
            var stored=vault.Book.Groups.Single(g=>g.ImportId=="v2:"+original.Key);
            Assert(stored.Name==original.Name&&stored.Url==original.Url&&stored.Enabled==original.Enabled&&
                original.Nodes.All(n=>vault.Book.Items.Any(x=>x.Group==stored.Id&&n.SourceKey==x.SourceKey&&x.Name==n.Name&&x.Spec==n.Spec)),
                "encrypted group, URL and membership agree with source");
            bool Matches(string id,string link)=>id==""?string.IsNullOrWhiteSpace(link):
                vault.Get(id).Name==link||vault.Get(id).SourceKey==link;
            Assert(Matches(stored.Previous,original.Previous)&&Matches(stored.Next,original.Next),"chain references match source");
        }
        var config=Profiles.FindV2Config();
        var active=JsonNode.Parse(Profiles.ReadChain(config))!.AsArray();
        var matched=vault.Locate(Profiles.ReadChain(config));
        Console.WriteLine($"Local match count: {matched.Length}");
        Assert(matched.Length>0,"locate current profile offline including transports");
        int available=0,privateAddress=0,ipv6=0,reserved=0,currentOk=0;
        foreach(var target in vault.Targets)
        {
            var node=target.Path!;
            var first=node.Previous??node.Main;
            string address=Targets.TryIp(first.Host,out var pin)?pin.ToString():"203.0.113.9";
            if(!ProtectedDns.Allowed(address)){
                if(address.Contains(':'))ipv6++;else privateAddress++;
                continue;
            }
            if(address==TunnelPlan.Resolver||first.Port is 53 or 853){reserved++;continue;}
            // Domain endpoints are replaced with an offline placeholder. Xray -test parses only.
            var plan=new TunnelPlan(node,address,[]);
            var tunnel=plan.Build(FixtureNetwork());
            if(matched.Contains(target.Id)){await Engine.CheckConfig(tunnel);currentOk++;}
            available++;
        }
        Console.WriteLine($"First-hop exclusions: IPv6={ipv6} nonpublic={privateAddress} reserved={reserved}, selected eligible={currentOk}");
        Assert(available>0,$"protected plans build offline for {available} nodes");
        Assert(matched.All(id=>{var n=vault.Targets.Single(t=>t.Id==id).Path!;
            return !Targets.TryIp((n.Previous??n.Main).Host,out var ip)||ProtectedDns.Allowed(ip.ToString());}),
            "current protected chain has an eligible first hop");
        static bool SameEndpoints(JsonArray a,JsonArray b)
        {
            if(a.Count!=b.Count)return false;
            for(int i=0;i<a.Count;i++)
            {
                if(a[i]!["protocol"]!.ToString()!=b[i]!["protocol"]!.ToString())return false;
                foreach(var key in new[]{"address","port","id","user","pass","password"})
                    if((a[i]!["settings"]?[key]?.ToString()??"")!=(b[i]!["settings"]?[key]?.ToString()??""))return false;
            }
            return true;
        }
        Assert(vault.Book.Items.Any(n=>SameEndpoints(active,JsonNode.Parse(vault.Resolve(n.Id))!.AsArray())),
            "installed active chain endpoints and credentials available in encrypted library");
        foreach(var g in vault.Book.Groups.Where(g=>g.Previous!=""||g.Next!=""))
        {
            foreach(var node in vault.Book.Items.Where(n=>n.Group==g.Id))
            {
                var real=vault.Resolve(node.Id);
                await Engine.Check(real,FreePort());
                Assert(JsonNode.Parse(real)!.AsArray().Count>=2,"reopened proxy chain passes Xray validation");
            }
        }
        var bytes=File.ReadAllBytes(Data.FileName("library.v2"));
        Assert(!vault.Book.Groups.Where(g=>g.Url!="").Select(g=>g.Url).Concat(items.Select(n=>n.Spec.Secret)).Where(s=>s.Length>7)
            .Any(s=>bytes.AsSpan().IndexOf(System.Text.Encoding.UTF8.GetBytes(s))>=0),"no plaintext node tokens or subscription links in vault");
    }
}
