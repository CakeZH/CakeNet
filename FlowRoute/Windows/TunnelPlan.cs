using System.Text.Json.Nodes;
namespace FlowRoute;

// The UAC helper receives validated field values, never arbitrary core JSON, file paths for
// executables to start, additional listeners, or API/logging options.
[System.Text.Json.Serialization.JsonUnmappedMemberHandling(System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow)]
internal sealed record TunnelPlan(NodePath Path,string Endpoint,List<Rule> Rules,string[]? Packs=null,bool LocalLink=false)
{
    internal const string Name="CakeNetTun";
    internal const string Resolver="1.1.1.1";
    internal const string DnsUrl="https://1.1.1.1/dns-query";
    internal NodeSpec First=>Path.Previous??Path.Main;
    internal static string? Unsupported(NodePath path)
    {
        var first=path.Previous??path.Main;
        if(first.Port is 53 or 853||first.Host==Resolver)return "与 DNS 保护冲突";
        if(!Targets.TryIp(first.Host,out var ip))return null;
        if(ip.AddressFamily==AddressFamily.InterNetworkV6)return "仅 IPv6";
        return ProtectedDns.Allowed(ip.ToString())?null:"非公网地址";
    }
    internal static string? Blocker(NetworkView view)
    {
        if(view.Managed)return "这台电脑的网络设置由组织管理，请先联系管理员。";
        var conflict=ProtectedMesh.Conflict(view.Adapters,view.Routes);
        if(view.V2Running&&conflict!=null)return "请先从托盘退出 v2rayN。"+conflict;
        if(view.V2Running)return "请先从任务栏托盘退出 v2rayN。CakeNet 会使用已经导入的节点。";
        if(conflict!=null)return conflict;
        if(view.Adapters.Any(ProtectedMesh.Identified))return "请先断开其他设备网络，再使用 CakeNet 直连。";
        if(view.Adapters.Any(n=>n.Online&&n.Name==Name))
            return "上一次网络连接尚未完全退出，请稍候并重新检查。";
        if(view.Adapters.Any(n=>n.Online&&n.Name.Contains("tun",StringComparison.OrdinalIgnoreCase)&&n.Kind=="vpn"&&!ProtectedMesh.Identified(n)))
            return "另一个全局隧道正在运行。请先断开，再重新检查。";
        if(view.AutoConfig||view.Proxy!="未启用")
            return "Windows 仍在使用其他代理。请先关闭原代理或自动配置，再重新检查。";
        var defaults=view.Routes.Where(r=>r.Network.EndsWith("/0")||r.Network.EndsWith("/1")).ToList();
        var nics=view.Adapters.Where(a=>a.Online&&defaults.Any(r=>r.Nic==a.Id)).ToList();
        if(nics.Count!=1||nics[0].Kind=="vpn"||!defaults.Any(r=>r.Network=="0.0.0.0/0")||defaults.Any(r=>r.Network.EndsWith("/1")||r.Total==0))
            return "请保留一个可用的默认网络（Wi-Fi 或网线），并断开其他全局 VPN。";
        if(view.Routes.Any(r=>r.Network.StartsWith("198.18.254.")))return "专用网络地址已被占用。";
        return null;
    }

    internal static Rule[] ActiveRules(Scene scene)=>scene.CurrentRules.Where(r=>r.Enabled)
        .Select(r=>scene.Selective?r:r with {Exit=r.Exit=="block"?"block":"v2ray"}).ToArray();
    internal static TunnelPlan ForScene(NodePath path,string endpoint,Scene scene)=>
        new(path,endpoint,[..ActiveRules(scene)],scene.Selective?scene.Split!.Groups.ToArray():null,scene.Selective&&scene.Split!.LocalLink);
    internal bool Selective=>Packs!=null;
    internal bool WarmDns=>Selective&&!Rules.Any(r=>r.Enabled&&r.Kind=="domain"&&
        r.Value.Equals(ProtectedDns.WarmHost,StringComparison.OrdinalIgnoreCase));
    internal static Scene ProtectedScene(Scene scene)=>scene.Selective
        ?scene with{Split=scene.Split! with{Rules=[..ActiveRules(scene)]},Client=""}
        :scene with{Rules=[..ActiveRules(scene)],Fallback="v2ray",Client=""};

    internal static NodeSpec WithAddress(NodeSpec node,string address)
    {
        node=node.Checked();
        if(!ProtectedDns.Allowed(address))throw new InvalidDataException("首跳节点需要可用的公网 IPv4 地址。");
        if(Targets.TryIp(node.Host,out var ip))
        {
            if(ip.ToString()!=address)throw new InvalidDataException("节点地址与配置不符。");
            return node;
        }
        return node with {
            Host=address,
            Sni=node.Security!="none"&&node.Sni==""?node.Host:node.Sni,
            HeaderHost=node.HeaderHost==""&&node.Network is "xhttp" or "ws" or "httpupgrade"?node.Host:node.HeaderHost,
            Authority=node.Network=="grpc"&&node.Authority==""?node.Host:node.Authority
        };
    }
    internal string Build(NetworkView view)
    {
        if(Blocker(view) is string reason)throw new InvalidOperationException(reason);
        if(Unsupported(Path) is string reasonText)throw new InvalidDataException("首跳"+reasonText+"，请更换节点。");
        if(Endpoint==Resolver)
            throw new InvalidDataException("这个首跳地址或端口与 DNS 保护冲突，请另选节点。");
        var outside=WithAddress(First,Endpoint);
        var pinned=Path.Previous!=null?Path with{Previous=outside}:Path with{Main=outside};
        // Top-level default is reject. The full-tunnel profile has no direct outbound.
        var outputs=new JsonArray(new JsonObject{["protocol"]="blackhole",["tag"]="deny"});
        foreach(var outbound in pinned.Outbounds())outputs.Add(outbound!.DeepClone());
        outputs.Add(new JsonObject{["protocol"]="dns",["tag"]="dns-out",["settings"]=new JsonObject()});
        var rules=new JsonArray{
            new JsonObject{["inboundTag"]=new JsonArray("resolver"),["outboundTag"]="proxy"},
            // Never forward a private device destination to the public proxy if its system route disappears.
            new JsonObject{["inboundTag"]=new JsonArray("device"),["ip"]=new JsonArray("100.64.0.0/10"),["outboundTag"]="deny"},
            new JsonObject{["inboundTag"]=new JsonArray("device"),["network"]="tcp,udp",["port"]="53",["outboundTag"]="dns-out"},
            new JsonObject{["ip"]=new JsonArray("::/0"),["outboundTag"]="deny"}
        };
        if(Rules==null||Rules.Count>500)throw new InvalidDataException("规则数量超过限制。");
        if(LocalLink&&Packs==null)throw new InvalidDataException("全部代理不允许内置互联走本地。");
        var scene=Packs==null?new Scene("safe","代理","v2ray",Rules)
            :new Scene("safe","代理","v2ray",[],Split:new(true,Packs,Rules,LocalLink));
        var validated=new Config("safe",[scene],[]).Validate().Active;
        var active=ActiveRules(validated);
        if(Packs==null)
        {
            static string Tag(Rule r)=>r.Exit=="block"?"deny":"proxy";
            foreach(var rule in active.Where(r=>r.Kind=="domain").OrderByDescending(r=>r.Value.Length))
            {
                string pattern=rule.Value.StartsWith("*.")?@"regexp:^.+\."+Regex.Escape(rule.Value[2..])+"$":"full:"+rule.Value;
                rules.Add(new JsonObject{["domain"]=new JsonArray(pattern),["outboundTag"]=Tag(rule)});
            }
            foreach(var rule in active.Where(r=>r.Kind=="ip").OrderByDescending(r=>Targets.Network(r.Value).Length))
                rules.Add(new JsonObject{["ip"]=new JsonArray(rule.Value),["outboundTag"]=Tag(rule)});
            foreach(var rule in active.Where(r=>r.Kind=="app"))
                rules.Add(new JsonObject{["process"]=new JsonArray(rule.Value.Replace('\\','/')),["outboundTag"]=Tag(rule)});
            rules.Add(new JsonObject{["inboundTag"]=new JsonArray("device"),["network"]="tcp,udp",["outboundTag"]="proxy"});
        }
        else if(!PoolAvailable(view.Routes))throw new InvalidOperationException("网站分流所需地址已被其他网络占用，请选择全部代理或关闭其他 VPN。");
        var root=new JsonObject
        {
            ["log"]=new JsonObject{["loglevel"]="none",["access"]="none",["error"]="none"},
            ["dns"]=new JsonObject{["servers"]=new JsonArray(DnsUrl),["tag"]="resolver",
                ["queryStrategy"]="UseIPv4",["disableFallback"]=true,["disableCache"]=true},
            ["inbounds"]=new JsonArray(new JsonObject
            {
                ["protocol"]="tun",["tag"]="device",
                ["settings"]=new JsonObject{["name"]=Name,["desc"]="CakeNet",["mtu"]=1400,
                    ["gateway"]=new JsonArray("198.18.254.1/30"),["dns"]=new JsonArray(Resolver),
                    ["autoSystemRoutingTable"]=new JsonArray("0.0.0.0/0"),["autoOutboundsInterface"]=Base(view).Name,
                    ["autoSystemWfpBlockLeak"]=ProtectedMesh.LeakProtection(Base(view),LocalLink&&Selective)},
                ["sniffing"]=new JsonObject{["enabled"]=true,["destOverride"]=new JsonArray("http","tls","quic"),["routeOnly"]=true}
            }),
            ["routing"]=new JsonObject{["domainStrategy"]="AsIs",["rules"]=rules},
            ["outbounds"]=outputs
        };
        if(Packs!=null)new SplitPolicy(active,Packs,LocalLink).Configure(root);
        return root.ToJsonString();
    }
    internal static bool SameUplink(Adapter original,Adapter[] now,RouteInfo[] routes)=>
        now.Any(a=>a.Online&&a.Index==original.Index&&a.Id==original.Id&&a.Name==original.Name&&a.Kind==original.Kind)&&
        routes.Any(r=>r.Network=="0.0.0.0/0"&&r.Nic==original.Id&&r.Index==original.Index)&&PoolAvailable(routes);
    internal static bool PoolAvailable(RouteInfo[] routes)
    {
        var pool=Targets.Network(SplitPolicy.Pool);
        return !routes.Select(r=>Targets.Network(r.Network)).Any(n=>n.Length>1&&
            (pool.Contains(n.Address)||n.Contains(pool.Address)));
    }
    internal static Adapter Base(NetworkView n)=>n.Adapters.Single(a=>a.Online&&n.Routes.Any(r=>r.Network=="0.0.0.0/0"&&r.Nic==a.Id));
    internal static void CheckBase(NetworkView n)
    {
        if(!Routes.IsSimpleInterface(Base(n).Index,2))
            throw new InvalidOperationException("检测到网络共享或转发，无法确认保护范围。");
    }
    internal static Adapter? Installed(Adapter[] adapters,RouteInfo[] routes)
    {
        var tun=adapters.FirstOrDefault(n=>n.Online&&n.Name==Name&&n.Kind=="vpn");
        if(tun==null||tun.Index<=0||!tun.Dns.Contains(Resolver)||tun.Dns.Any(d=>d!=Resolver))return null;
        if(!routes.Any(r=>r.Nic==tun.Id&&r.Network=="0.0.0.0/0"))return null;
        return tun;
    }
    internal static bool IsDefault(int index)
        =>Routes.BestIndex(IPAddress.Parse(Resolver))==index&&Routes.BestIndex(IPAddress.Parse("9.9.9.9"))==index;
}
