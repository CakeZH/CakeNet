using System.Buffers.Binary;
using System.Text.Json.Nodes;
namespace FlowRoute;

// A tsnet node has no Windows routes. This snapshot is ONLY for a second,
// explicitly connected Windows Tailscale client. The UI cannot supply it.
internal sealed record ProtectedMesh(int Index,string Local,string[] Peers)
{
    // Tailscale tsconst.WintunInterfaceGUID. Adapter names alone are not proof.
    internal const string WindowsId="nic:{37217669-42da-4657-a55b-0d995d328250}";
    internal const uint Start=0x64400000, End=0x647fffff;
    internal static bool CanOperate(string action,bool opening,bool active,bool ready,bool embedded,bool installed)
    {
        if(action is "clear" or "ssh-stop")return true;
        if(opening)return false;
        if(!active)return true;
        if(!ready)return embedded&&action is "read" or "pause" or "orca-stop" or "reject";
        if(action=="source")return installed;
        if(action=="client"||action=="install")return false;
        return embedded||installed&&action!="connect";
    }
    internal static uint Number(string s)=>BinaryPrimitives.ReadUInt32BigEndian(IPAddress.Parse(s).GetAddressBytes());
    internal static string Dotted(uint x)=>$"{x>>24}.{x>>16&255}.{x>>8&255}.{x&255}";
    private static bool Official(Adapter n)=>string.Equals(n.Id,WindowsId,StringComparison.OrdinalIgnoreCase);
    internal static bool Identified(Adapter n)=>Official(n)&&n.Index>0&&MeshSnapshot.IsInterface(n)&&
        n.Addresses.Count(MeshSnapshot.IsAddress)==1&&MeshSnapshot.OwnsAddress(n,n.Addresses.Single(MeshSnapshot.IsAddress));
    private static bool IsTail6(IPAddress ip)=>ip.AddressFamily==AddressFamily.InterNetworkV6&&
        ip.GetAddressBytes() is [0xfd,0x7a,0x11,0x5c,0xa1,0xe0,..];
    private static bool ExpectedDns(string s)
    {
        if(!IPAddress.TryParse(s,out var ip))return false;
        // Windows exposes its three default IPv6 placeholders with a zone ID
        // through NetworkInterface, e.g. fec0:0:0:ffff::1%11. Match address bytes.
        return new IPAddress(ip.GetAddressBytes()).ToString() is "100.100.100.100" or "fd7a:115c:a1e0::53"
            or "fec0:0:0:ffff::1" or "fec0:0:0:ffff::2" or "fec0:0:0:ffff::3";
    }
    private static bool ExpectedAddress(string s)=>IPAddress.TryParse(s,out var ip)&&
        (MeshSnapshot.IsAddress(s)||IsTail6(ip)||ip.IsIPv6LinkLocal||ip.GetAddressBytes() is [169,254,_,_]);
    private static bool PrivateRoute(string s)
    {
        var parts=s.Split('/');
        if(parts.Length!=2||!IPAddress.TryParse(parts[0],out var ip)||!int.TryParse(parts[1],out int len))return false;
        if(ip.AddressFamily==AddressFamily.InterNetworkV6)
            return len<=128&&((len>=48&&IsTail6(ip))||(len>=64&&ip.IsIPv6LinkLocal)||(len>=8&&ip.IsIPv6Multicast));
        if(len>32)return false;
        var a=ip.GetAddressBytes();
        return len>=10&&Number(ip.ToString()) is >=Start and <=End || len>=16&&a is [169,254,..] ||
            len>=4&&a[0] is >=224 and <=239 || len==32&&ip.Equals(IPAddress.Broadcast);
    }
    internal static string? Conflict(Adapter[] adapters,RouteInfo[] routes)
    {
        var links=adapters.Where(n=>n.Online&&(Official(n)||MeshSnapshot.IsInterface(n))).ToArray();
        if(links.Length==0)return null;
        var nic=links[0];
        if(links.Length!=1||!Official(nic)||nic.Addresses.Any(a=>!ExpectedAddress(a))||
            nic.Addresses.Any(MeshSnapshot.IsAddress)&&!Identified(nic))
            return "无法核实 Tailscale 专用网卡。请检查其他 VPN，或断开已安装版后使用内置版。";
        if(routes.Any(r=>(r.Nic==nic.Id||r.Index==nic.Index)&&!PrivateRoute(r.Network)))
            return "已安装的 Tailscale 正在接管其他网络。请关闭出口节点和子网路由后重试，内置互联可以保留。";
        if(nic.Dns.Any(s=>!ExpectedDns(s)))
            return "已安装的 Tailscale 使用了其他 DNS。请先停用该客户端的 DNS 设置，或改用内置版。";
        return null;
    }
    internal static ProtectedMesh FromSnapshot(Adapter n,MeshSnapshot s,Func<string,bool> routed)
    {
        if(!Identified(n)||!s.Connected||s.UsesExit||s.Self==null||!MeshSnapshot.OwnsAddress(n,s.Self.Address))
            throw new InvalidOperationException("请确认已安装的 Tailscale 已登录且未选择出口节点，或断开已安装版后使用内置版。");
        var ips=s.Peers.Select(p=>p.Address).Where(MeshSnapshot.IsAddress).Where(routed)
            .Distinct(StringComparer.Ordinal).OrderBy(Number).ToArray();
        return new(n.Index,s.Self.Address,ips);
    }
    internal static async Task<ProtectedMesh?> Capture(NetworkView network)
    {
        var nic=network.Adapters.SingleOrDefault(Identified);
        if(nic==null)return null;
        // Signature-checked CLI, invoked only as the desktop user. The administrator
        // process independently validates the adapter and route constraints below.
        var state=await new LocalTailscale().Read();
        return FromSnapshot(nic,state,ip=>Routes.BestIndex(IPAddress.Parse(ip))==nic.Index);
    }
    internal bool Allows(string local,string peer)=>local==Local&&Peers.Contains(peer,StringComparer.Ordinal);
    internal bool Matches(Adapter n)=>Index==n.Index&&Identified(n)&&n.Addresses.Contains(Local);
    internal void Validate(NetworkView view)
    {
        if(Index<=0||!MeshSnapshot.IsAddress(Local)||!view.Adapters.Any(Matches)||
           Peers==null||Peers.Length>4096||Peers.Any(ip=>!MeshSnapshot.IsAddress(ip)||ip==Local)||
           Peers.Distinct().Count()!=Peers.Length||Conflict(view.Adapters,view.Routes)!=null)
            throw new InvalidDataException("Tailscale 设备或网卡已变化，请刷新后重新开启代理。");
    }
    internal static bool Intact(ProtectedMesh? profile,Adapter[] nics,RouteInfo[] routes)
    {
        if(Conflict(nics,routes)!=null)return false;
        var nic=nics.SingleOrDefault(Identified);
        // With no snapshot, the normal 'all' guard remains installed, including
        // for any newly arriving Tailscale interface. Never expand a running lease.
        if(profile==null)return true;
        if(nic!=null)return profile.Matches(nic);
        // Do not silently reuse the old index or address for a different adapter.
        return !nics.Any(n=>n.Online&&!Official(n)&&(n.Index==profile.Index||n.Addresses.Contains(profile.Local)));
    }
    // Everything except the verified IPv4 peer set. Adjacent aligned blocks
    // are emitted as a single CIDR, never as application-wide permit rules.
    internal IEnumerable<(uint Network,int Bits)> OutsidePeers()
    {
        foreach(var range in Complement(Peers.Select(p=>((ulong)Number(p),1UL))))yield return range;
    }
    private static IEnumerable<(uint Network,int Bits)> Complement(IEnumerable<(ulong First,ulong Size)> omitted)
    {
        ulong start=0;
        foreach(var (end,count) in omitted.OrderBy(r=>r.First).Append((1UL<<32,0UL)))
        {
            if(end<start||end+count>(1UL<<32))throw new InvalidDataException("网络保护范围无效。");
            while(start<end)
            {
                ulong size=start==0?1UL<<32:start&(~start+1);
                while(size>end-start)size>>=1;
                yield return ((uint)start,32-System.Numerics.BitOperations.Log2(size));
                start+=size;
            }
            start=end+count;
        }
    }
    internal static JsonArray LeakProtection(ProtectedMesh? plan)
    {
        // Xray owns a separate WFP sublayer. Keep its static denies for the
        // whole address space except verified peers and private TCP/22.
        // The supervisor independently blocks that last tuple at ALE even
        // with no SSH session, before Xray starts and until it exits.
        var filters=new JsonArray("dns","[::/0]:all");
        var omitted=(plan?.Peers??[]).Select(p=>((ulong)Number(p),1UL)).ToList();
        foreach(var block in SshRoute.PrivateBlocks)
        {
            omitted.Add((Number(block.Address.ToString()),1UL<<(32-block.Length)));
            foreach(string selector in new[]{"udp","icmp","tcp/1-21","tcp/23-65535"})
                filters.Add($"{block.Text}:{selector}");
        }
        foreach(var (network,bits) in Complement(omitted))filters.Add($"{Dotted(network)}/{bits}:all");
        return filters;
    }
}
