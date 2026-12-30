using System.Text.Json.Nodes;
namespace FlowRoute;

internal sealed record RoutePreview(string Exit,string Reason,string Target);

// One sequence for Xray and the offline preview. Preview describes a new
// connection with the supplied name/address, not observed traffic.
internal sealed class SplitPolicy
{
    internal const string Pool="198.19.0.0/16";
    private static readonly NetBlock PoolBlock=Targets.Network(Pool);
    private static readonly NetBlock MeshBlock=Targets.Network("100.64.0.0/10");
    private static readonly string[] DriveRoots=Enumerable.Range('A',26).Select(i=>(char)i+":/").ToArray();
    private sealed record Decision(string Field,string[] Values,string Exit,string Reason);
    private readonly List<Decision> choices=[];
    private static JsonArray Values(IEnumerable<string> values)
    {
        var a=new JsonArray();
        foreach(var v in values.Distinct(StringComparer.Ordinal))a.Add(v);
        return a;
    }
    private static string Field(string kind)=>kind switch{"app"=>"process","domain"=>"domain","ip"=>"ip",
        _=>throw new InvalidDataException("未知规则类型。")};
    private static string Pattern(Rule rule)=>rule.Kind switch{
        "app"=>rule.Value.Replace('\\','/'),
        "domain" when !rule.Value.StartsWith("*.")=>"full:"+rule.Value,
        _=>rule.Value
    };
    private static string XrayPattern(string value)=>value.StartsWith("*.",StringComparison.Ordinal)
        ?@"regexp:^.+\."+Regex.Escape(value[2..])+"$":value;

    internal SplitPolicy(IEnumerable<Rule> validated,string[] groups,bool localLink=false)
    {
        SplitCatalog.Check(groups);
        var enabled=validated.Where(r=>r.Enabled).ToArray();
        var packs=SplitCatalog.Groups.Where(p=>groups.Contains(p.Id,StringComparer.Ordinal)).ToArray();
        void Add(string field,string[] values,string exit,string label)
        {
            if(values.Length>0)choices.Add(new(field,values,exit,label));
        }
        void Manual(Rule r)=>Add(Field(r.Kind),[Pattern(r)],r.Exit,"自定义规则 · "+(r.Kind=="app"?r.Label:r.Value));
        // Blocking is absolute. A deliberate app override applies even to
        // matching sites. Otherwise editor traffic wins over per-site choices.
        foreach(var r in enabled.Where(r=>r.Exit=="block"))Manual(r);
        // Only this version's embedded network process may prefer local
        // transport. A same-named file elsewhere keeps the proxy rule.
        if(localLink)Add("process",[Apps.InstalledPath(LinkProcess.RuntimePath).Replace('\\','/')],"direct","内置互联 · 优先直连");
        Add("process",SplitCatalog.Variants(SplitCatalog.CorePrograms),"v2ray","CakeNet 与设备互联");
        foreach(var r in enabled.Where(r=>r.Exit!="block"&&r.Kind=="app"))Manual(r);
        foreach(var p in packs)Add("process",SplitCatalog.Variants(p.Programs),"v2ray",p.Title);
        foreach(var r in enabled.Where(r=>r.Exit!="block"&&r.Kind=="domain")
            .OrderBy(r=>r.Value.StartsWith("*.",StringComparison.Ordinal)).ThenByDescending(r=>r.Value.Length))Manual(r);
        foreach(var r in enabled.Where(r=>r.Exit!="block"&&r.Kind=="ip").OrderByDescending(r=>Targets.Network(r.Value).Length))Manual(r);
        foreach(var p in packs)Add("domain",p.Domains.Select(d=>d.StartsWith("full:",StringComparison.Ordinal)?d:"domain:"+d).ToArray(),"v2ray",p.Title);
    }

    internal static RoutePreview Preview(Scene scene,string query,string application="")
    {
        if(!scene.Selective)throw new InvalidOperationException("请先选择按需代理。");
        query=query.Trim();application=application.Trim();
        if(query.Length>2048||application.Length>512||application.Any(char.IsControl))throw new InvalidDataException("目标无效。");
        if(application.Length!=0)
        {
            if(application.Contains('\\')||application.Contains('/'))
            {
                application=Apps.ValidatePath(application.Replace('/','\\'));
                if(scene.Split!.LocalLink&&application.Equals(LinkProcess.RuntimePath,StringComparison.OrdinalIgnoreCase))
                    application=Apps.InstalledPath(LinkProcess.RuntimePath);
            }
            else if(!Regex.IsMatch(application,@"\A[^:/\\*?""<>|]+\.[eE][xX][eE]\z"))throw new InvalidDataException("请输入应用的 .exe 文件名。");
            else
            {
                var file=application;
                var matches=scene.CurrentRules.Where(r=>r.Enabled&&r.Kind=="app"&&
                    Path.GetFileName(r.Value).Equals(file,StringComparison.OrdinalIgnoreCase)).ToList();
                if(matches.Count>1)throw new InvalidDataException("有多个同名应用，请输入完整 .exe 路径。");
                if(matches.Count==1)application=matches[0].Value;
            }
        }
        if(application.Length==0&&query.Length==0)throw new InvalidDataException("请输入网址、IP 或应用名。");
        string host=query.Length==0?"":Targets.ParseQuery(query);
        var target=application.Length>0?Path.GetFileName(application)+(host==""?"":" · "+host):host;
        IPAddress? address=null;
        if(host.Length!=0&&Targets.TryIp(host,out var ip))
        {
            address=ip;
            if(IPAddress.IsLoopback(ip))return new("system","本机回环，不经过代理网卡",target);
            if(ip.AddressFamily==AddressFamily.InterNetworkV6)return new("block","IPv6 外联保护",target);
            if(MeshBlock.Contains(ip))return new("block","保留地址，禁止外联",target);
            if(PoolBlock.Contains(ip))return new("block","网站识别保留地址，请输入原域名",target);
        }
        var policy=new SplitPolicy(scene.Split!.Rules,scene.Split.Groups,scene.Split.LocalLink);
        string process=Path.GetFileNameWithoutExtension(application);
        var path=application.Replace('\\','/');
        foreach(var c in policy.choices)
        {
            foreach(var pattern in c.Values)
            {
                bool match=c.Field switch{
                    "domain" when host.Length>0&&address==null=>DomainMatch(host,pattern),
                    "ip" when address!=null=>Targets.Network(pattern).Contains(address),
                    "process" when path.Length!=0=>pattern.Contains('/')
                        ?pattern==path:pattern==process,
                    _=>false
                };
                if(match)return new(c.Exit,c.Reason,target);
            }
        }
        return new("direct","未命中代理规则，默认走本地",target);
    }

    private static bool DomainMatch(string host,string pattern)
    {
        if(pattern.StartsWith("full:",StringComparison.Ordinal))return host==pattern[5..];
        if(pattern.StartsWith("*.",StringComparison.Ordinal))return host.EndsWith(pattern[1..],StringComparison.Ordinal);
        string suffix=pattern[7..];
        return host==suffix||host.EndsWith("."+suffix,StringComparison.Ordinal);
    }

    internal void Configure(JsonObject root)
    {
        var outputs=root["outbounds"]!.AsArray();
        // Keep the blackhole first. Only selected decisions may use the direct
        // outbound. A failed proxy or DNS lookup has no fallback to freedom.
        outputs.Add(new JsonObject{["protocol"]="freedom",["tag"]="local",["settings"]=new JsonObject{
            ["targetStrategy"]="ForceIPv4",
            ["firewall"]=new JsonArray(new JsonObject{["action"]="block",["ip"]=new JsonArray(
                "::/0","0.0.0.0/8","127.0.0.0/8","169.254.0.0/16","100.64.0.0/10","198.18.254.0/30",Pool,"224.0.0.0/3")})}});
        var rules=root["routing"]!["rules"]!.AsArray();
        // A stale synthetic IP without a valid mapping must never leave the PC.
        rules.Add(new JsonObject{["inboundTag"]=new JsonArray("device"),["ip"]=new JsonArray(Pool),["outboundTag"]="deny"});
        for(int i=0;i<choices.Count;)
        {
            var c=choices[i++];
            var list=c.Values.ToList();
            while(i<choices.Count&&choices[i].Field==c.Field&&choices[i].Exit==c.Exit)
                list.AddRange(choices[i++].Values);
            string tag=c.Exit switch{"block"=>"deny","v2ray"=>"proxy","direct"=>"local",_=>throw new InvalidDataException("无效的分流出口。")};
            var entry=new JsonObject{["inboundTag"]=new JsonArray("device"),[c.Field]=Values(list.Select(XrayPattern)),["outboundTag"]=tag};
            // An unknown process could be one of the protected applications.
            if(c.Exit=="direct"&&c.Field!="process")entry["process"]=Values(DriveRoots);
            rules.Add(entry);
        }
        rules.Add(new JsonObject{["inboundTag"]=new JsonArray("device"),["process"]=Values(DriveRoots),["outboundTag"]="local"});
        rules.Add(new JsonObject{["inboundTag"]=new JsonArray("device"),["network"]="tcp,udp",["outboundTag"]="proxy"});

        // Keep valid answers in this Xray process only. The readiness probe
        // must exercise a real trip through the node even with a warm cache.
        // finalQuery prevents a failed probe from falling back to the cache.
        var dns=root["dns"]!;
        dns["disableCache"]=false;
        dns["serveStale"]=false;
        dns["servers"]!.AsArray().Add(new JsonObject{
            ["address"]=TunnelPlan.DnsUrl,["domains"]=new JsonArray("full:"+ProtectedDns.ProbeHost),
            ["disableCache"]=true,["skipFallback"]=true,["finalQuery"]=true
        });

        // Hold a short-lived mapping for selected system DNS lookups so the
        // original host is available even for SSH, encrypted SNI and non-HTTP.
        var names=Values(choices.Where(c=>c.Exit=="v2ray"&&c.Field=="domain")
            .SelectMany(c=>c.Values).Where(d=>!DomainMatch(ProtectedDns.ProbeHost,d)).Select(XrayPattern));
        if(names.Count==0)return;
        root["fakedns"]=new JsonObject{["ipPool"]=Pool,["poolSize"]=32768};
        dns["servers"]!.AsArray().Add(new JsonObject{["address"]="fakedns",["domains"]=names,
            ["queryStrategy"]="UseIPv4",["skipFallback"]=true});
        // Only the already configured, proxied DoH resolver may answer real-IP
        // lookups. Direct outbounds explicitly force IPv4 via this same resolver.
        dns["disableFallback"]=false;
        root["inbounds"]![0]!["sniffing"]!["destOverride"]=new JsonArray("fakedns","http","tls","quic");
    }
}
