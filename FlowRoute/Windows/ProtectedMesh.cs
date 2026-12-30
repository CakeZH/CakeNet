using System.Buffers.Binary;
using System.Text.Json.Nodes;
namespace FlowRoute;

// Detect an existing third-party adapter only as a route conflict.
// The direct pair never invokes another VPN or reuses its routes.
internal static class ProtectedMesh
{
    // Tailscale tsconst.WintunInterfaceGUID. Adapter names alone are not proof.
    internal const string WindowsId="nic:{37217669-42da-4657-a55b-0d995d328250}";
    internal const uint Start=0x64400000, End=0x647fffff;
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
            return "无法核实 Tailscale 专用网卡。请检查其他 VPN，或断开该客户端后重试。";
        if(routes.Any(r=>(r.Nic==nic.Id||r.Index==nic.Index)&&!PrivateRoute(r.Network)))
            return "已安装的 Tailscale 正在接管其他网络。请关闭出口节点和子网路由后重试。";
        if(nic.Dns.Any(s=>!ExpectedDns(s)))
            return "已安装的 Tailscale 使用了其他 DNS。请先停用该客户端的 DNS 设置。";
        return null;
    }
    internal static bool Intact(Adapter[] nics,RouteInfo[] routes)=>
        Conflict(nics,routes)==null&&!nics.Any(Identified);
    internal static IEnumerable<(uint Network,int Bits)> Complement(IEnumerable<(ulong First,ulong Size)> omitted)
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
    internal static JsonArray LeakProtection(Adapter? uplink=null,bool direct=false)
    {
        // The strict profile and selective without device opt-in never
        // delegate a single LAN socket to the desktop.
        if(!direct)return new JsonArray("dns","[::/0]:all","0.0.0.0/0:all");
        // Keep all of Xray's "dns" protections. When the physical interface has
        // private resolvers, scope the TCP/53 part to their exact complement.
        // Our own WFP session denies private TCP even to those addresses from
        // before core startup until after its exit, except for a bound socket
        // granted following an explicit prompt in the desktop.
        var servers=uplink==null?[]:SshLanDns.Addresses(uplink);
        var filters=servers.Length==0?new JsonArray("dns","[::/0]:all"):
            new JsonArray("windnsclient","udp/53","853","[::/0]:all");
        if(servers.Length>0)
            foreach(var (ip,length) in Complement(servers.Select(d=>((ulong)Number(d),1UL))))
                filters.Add($"{Dotted(ip)}/{length}:tcp/53");
        var omitted=new List<(ulong First,ulong Size)>();
        foreach(var block in SshRoute.PrivateBlocks)
        {
            omitted.Add((Number(block.Address.ToString()),1UL<<(32-block.Length)));
            bool hasResolver=servers.Any(s=>block.Contains(IPAddress.Parse(s)));
            filters.Add($"{block.Text}:udp");filters.Add($"{block.Text}:icmp");
            foreach(string value in DirectSocket.TcpExclusions(hasResolver))filters.Add($"{block.Text}:{value}");
        }
        foreach(var (network,bits) in Complement(omitted))filters.Add($"{Dotted(network)}/{bits}:all");
        return filters;
    }
}
