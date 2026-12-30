namespace FlowRoute;

// No names, loopback, link-local services, public destinations, local
// addresses or network/gateway addresses. Never use a DNS fallback.
internal sealed record SshRoute(string Target,string Nic,int Index,string Source,string DefaultGateway,string Prefix,string NextHop)
{
    internal const int ServerPort=22, EntryPort=2222, MaxConnections=6;
    internal static readonly NetBlock[] PrivateBlocks=[Targets.Network("10.0.0.0/8"),Targets.Network("172.16.0.0/12"),Targets.Network("192.168.0.0/16")];

    internal static bool IsHost(string? value)
    {
        if(value==null||value.Length is <7 or >15||!IPAddress.TryParse(value,out var ip)||
            ip.AddressFamily!=AddressFamily.InterNetwork||ip.ToString()!=value)return false;
        return ip.GetAddressBytes()[3] is not (0 or 255) && PrivateBlocks.Any(n=>n.Contains(ip));
    }
    internal static string Check(string value)=>IsHost(value)?value:
        throw new InvalidDataException("请填写服务器的内网 IPv4 地址，如 192.168.12.34。仅支持 SSH 端口 22。");
    internal static bool IsSource(string? value)
    {
        if(value==null||!IPAddress.TryParse(value,out var ip)||ip.ToString()!=value||ip.AddressFamily!=AddressFamily.InterNetwork)return false;
        var b=ip.GetAddressBytes();
        return b[0] is >0 and <224 and not 127 && b is not [169,254,_,_] &&
            b is not [100,>=64 and <=127,_,_] && b is not [198,18 or 19,_,_];
    }
    private static InvalidOperationException Unsupported()=>new("无法确认本机到服务器的内网路径。请检查 Wi-Fi 或网线，勿使用本机、网关、DNS 或其他 VPN 的地址。");
    internal static SshRoute Select(string address,Adapter[] adapters,RouteInfo[] routes)=>
        PathTo(address,adapters,routes,false);

    // A hint for the device page, never authority to start a tunnel. These
    // default routes would fail PathTo for every supported private address.
    // A VPN adapter alone (for instance an idle Tailscale) is not a conflict.
    internal static string UplinkIssue(Adapter[] adapters,RouteInfo[] routes,bool v2Running)
    {
        var defaults=(from r in routes
                      join a in adapters on (r.Nic,r.Index) equals (a.Id,a.Index)
                      where r.Network=="0.0.0.0/0" && a.Online && a.Index>0 &&
                            !(a.Kind=="vpn" && a.Name==TunnelPlan.Name)
                      select a).ToArray();
        if(defaults.Any(a=>a.Kind=="vpn"))
            return v2Running&&defaults.Any(a=>a.Kind=="vpn"&&a.Name.Equals("xray_tun",StringComparison.OrdinalIgnoreCase))?"xray":"vpn";
        return defaults.Length>1?"multiple":"";
    }
    internal static string CurrentUplinkIssue()
    {
        try
        {
            var adapters=Networks.Adapters();
            return UplinkIssue(adapters,Routes.Read(adapters),Apps.Running("v2rayN"));
        }
        // A failed diagnostic must not interrupt unrelated live channels.
        // Capture still performs its own mandatory checks before consent.
        catch{return "";}
    }

    // Never use a DNS destination as an SSH server, or an arbitrary SSH
    // server as a resolver. Both paths require one stable physical uplink.
    internal static SshRoute Resolver(string address,Adapter[] adapters,RouteInfo[] routes)=>
        PathTo(address,adapters,routes,true);
    private static SshRoute PathTo(string address,Adapter[] adapters,RouteInfo[] routes,bool resolver)
    {
        var ip=IPAddress.Parse(Check(address));
        if(adapters.Any(a=>a.Addresses.Contains(address)||!resolver&&a.Dns.Contains(address))||
           routes.Any(r=>!resolver&&r.Gateway==address||r.Network==address+"/32"&&r.Local))throw Unsupported();
        var active=adapters.Where(a=>a.Online&&a.Index>0).ToArray();
        // Only the ordinary uplink may carry the SSH leg. Ignore our own
        // default TUN route, never a competing VPN or a more specific route.
        var candidates=(from r in routes
                        join a in active on (r.Nic,r.Index) equals (a.Id,a.Index)
                        where !r.Network.Contains(':')
                        let prefix=Targets.Network(r.Network)
                        where prefix.Contains(ip) && !(a.Name==TunnelPlan.Name && a.Kind=="vpn" && prefix.Length<=1)
                        orderby prefix.Length descending,r.Total
                        select (Route:r,Nic:a,Block:prefix)).ToArray();
        if(candidates.Length==0)throw Unsupported();
        var best=candidates[0];
        var defaults=candidates.Where(c=>c.Block.Length==0).ToArray();
        if(defaults.Length!=1||best.Nic.Kind is not ("wifi" or "wired")||defaults[0].Nic.Id!=best.Nic.Id||
           candidates.Count(c=>c.Block.Length==best.Block.Length&&c.Route.Total==best.Route.Total)!=1||
           best.Block.Length is 1 or 31)throw Unsupported();
        if(resolver&&!SshLanDns.Addresses(best.Nic).Contains(address))throw Unsupported();
        if(best.Block.Length is >0 and <31)
        {
            uint first=ProtectedMesh.Number(best.Block.Address.ToString());
            uint end=first|(uint.MaxValue>>best.Block.Length);
            if(ProtectedMesh.Number(address)==first||ProtectedMesh.Number(address)==end)throw Unsupported();
        }
        var sources=best.Nic.Addresses.Where(IsSource).Distinct().ToArray();
        if(sources.Length!=1||sources[0]==address)throw Unsupported();
        return new(address,best.Nic.Id,best.Nic.Index,sources[0],defaults[0].Route.Gateway,best.Block.Text,best.Route.Gateway);
    }
    internal static SshRoute Capture(string address)
    {
        var adapters=Networks.Adapters();
        var path=Select(address,adapters,Routes.Read(adapters));
        if(!Routes.IsSimpleInterface(path.Index,2))throw Unsupported();
        return path;
    }
    internal bool Current()
    {
        try{return this==Capture(Target);}
        catch{return false;}
    }
    internal Socket Bound()
    {
        if(!Current())throw Unsupported();
        return BindSocket(IPAddress.Parse(Source),Index);
    }
    // Windows accepts IP_UNICAST_IF in network order and reports the
    // selected index in host order. Verify what the socket will use.
    private const SocketOptionName UnicastInterface=(SocketOptionName)31;
    internal static bool Pinned(Socket socket,int index)=>index>0&&
        socket.GetSocketOption(SocketOptionLevel.IP,UnicastInterface) is int selected&&selected==index;
    internal static Socket BindSocket(IPAddress source,int index)
    {
        if(index<=0||source.AddressFamily!=AddressFamily.InterNetwork)throw Unsupported();
        var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
        try
        {
            socket.ExclusiveAddressUse=true;
            socket.NoDelay=true;
            socket.SetSocketOption(SocketOptionLevel.IP,UnicastInterface,IPAddress.HostToNetworkOrder(index));
            socket.Bind(new IPEndPoint(source,0));
            if(!Pinned(socket,index)||socket.LocalEndPoint is not IPEndPoint local||!local.Address.Equals(source)||local.Port<1024)throw Unsupported();
            return socket;
        }
        catch{socket.Dispose();throw;}
    }
}

internal sealed record SshGrant(string Target,string Source,int Index,int[] Ports,bool Lookup=false)
{
    internal bool Valid=>SshRoute.IsHost(Target)&&SshRoute.IsSource(Source)&&Source!=Target&&Index>0&&
        Ports is {Length:>0 and <=SshRoute.MaxConnections}&&(!Lookup||Ports.Length==1)&&Ports.All(p=>p is >=1024 and <=65535)&&Ports.Distinct().Count()==Ports.Length;
    internal bool Matches(SshRoute path)=>Valid&&path.Target==Target&&path.Source==Source&&path.Index==Index;
}
