namespace FlowRoute;

internal sealed partial class TrafficGuard
{
    // Windows SDK fwpmu.h. Transport layers support interface index, flags, local/remote
    // addresses and ports. FWP_V4_ADDR_AND_MASK consists of two host-order UINT32s.
    internal static readonly Guid InboundV4=new("5926dfc8-e3cf-4426-a283-dc393f5d0f9d");
    internal static readonly Guid LocalAddress=new("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957");
    internal const uint V4MaskType=256;
    [StructLayout(LayoutKind.Sequential)]
    internal readonly struct IpMask(uint address,int bits)
    {
        internal readonly uint Address=address;
        internal readonly uint Mask=bits==0?0:uint.MaxValue<<(32-bits);
        internal bool Contains(uint value)=>(value&Mask)==Address;
    }

    // Block-only constraints. No Windows Firewall allow rule, persistent state,
    // route injection or exception for an entire application, user or adapter.
    private static IEnumerable<GuardRule> MeshRules(ProtectedMesh m)
    {
        var index=(uint)m.Index;
        var ip=ProtectedMesh.Number(m.Local);
        var outside=m.OutsidePeers().Select(p=>new IpMask(p.Network,p.Bits)).ToArray();
        foreach(var layer in new[]{V4,InboundV4})
        {
            var remoteTraffic=new Condition(Flags,NoneSet,U32,1);
            var here=new Condition(InterfaceIndex,Equal,U32,index);
            var elsewhere=new Condition(InterfaceIndex,NotEqual,U32,index);
            yield return new(layer,[remoteTraffic,here,new(LocalAddress,NotEqual,U32,ip)]);
            yield return new(layer,[remoteTraffic,elsewhere,new(LocalAddress,Equal,U32,ip)]);
            // No raw 100.64/10 packets through another adapter, even if a route changes.
            yield return new(layer,[remoteTraffic,elsewhere],RemoteMask:new IpMask(ProtectedMesh.Start,10));
            foreach(var prefix in outside)
                yield return new(layer,[remoteTraffic,here],RemoteMask:prefix);
            foreach(uint proto in new uint[]{6,17})
            foreach(uint port in new uint[]{53,853})
            foreach(var field in new[]{RemotePort,LocalPort})
                yield return new(layer,[remoteTraffic,here,new(Protocol,Equal,U8,proto),new(field,Equal,U16,port)]);
        }
    }
}
