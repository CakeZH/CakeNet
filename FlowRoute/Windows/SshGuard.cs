namespace FlowRoute;

internal sealed partial class TrafficGuard
{
    // Mirror the private non-UDP default deny in both directions, including
    // TCP/0 and IP protocols without ports. Xray still covers all UDP and
    // keeps its narrowly scoped DHCP allowance. Nothing opens a listener.
    internal static IEnumerable<GuardRule> PrivateDenies(int tun)
    {
        foreach(var block in SshRoute.PrivateBlocks)
        foreach(var layer in new[]{ConnectV4,AcceptV4})
        {
            var conditions=new List<Condition>{new(Flags,NoneSet,U32,1),new(Protocol,NotEqual,U8,17)};
            if(tun>0)conditions.Add(new(InterfaceIndex,NotEqual,U32,(uint)tun));
            yield return new(layer,[..conditions],RemoteMask:new IpMask(ProtectedMesh.Number(block.Address.ToString()),block.Length));
        }
    }

    // A socket must first be exclusively bound by the desktop. Permit its
    // exact IPv4 five-tuple on the confirmed NIC and only the desktop at
    // ALE. No general exemption for SSH, a process, or the entire network.
    internal static IEnumerable<GuardRule> SshSocketRules(SshGrant grant,int tun,int uplink,IntPtr desktop)
    {
        if(!grant.Valid||desktop==IntPtr.Zero||grant.Index!=uplink||uplink==tun||tun<=0)
            throw new InvalidDataException("无效的 SSH 连接。");
        var image=new Condition(AppId,Equal,ByteBlob,0);
        image.Data.Value=(ulong)desktop.ToInt64();
        foreach(int port in grant.Ports)
        {
            Condition[] exact=[
                new(Protocol,Equal,U8,6),new(InterfaceIndex,Equal,U32,(uint)uplink),
                new(LocalAddress,Equal,U32,ProtectedMesh.Number(grant.Source)),new(LocalPort,Equal,U16,(uint)port),
                new(RemoteAddress,Equal,U32,ProtectedMesh.Number(grant.Target)),new(RemotePort,Equal,U16,22)];
            yield return new(ConnectV4,[image,..exact],SshOnly:true);
            yield return new(V4,exact,SshOnly:true);
            // A matching flow must never fall into the root TUN, another
            // interface or another uplink when routes change.
            yield return new(V4,[new(Protocol,Equal,U8,6),new(InterfaceIndex,NotEqual,U32,(uint)uplink),
                new(LocalAddress,Equal,U32,ProtectedMesh.Number(grant.Source)),new(LocalPort,Equal,U16,(uint)port)]);
        }
    }
    private static void CheckSshPermit(GuardRule rule,uint count)
    {
        var c=rule.Conditions;
        bool Has(Guid field,uint type,Func<ulong,bool> match)=>c.Count(x=>x.Field==field&&x.Match==Equal&&x.Data.Type==type&&match(x.Data.Value))==1;
        bool ale=rule.Layer==ConnectV4;
        if(rule.CoreOnly||rule.RemoteMask!=null||rule.ProtocolInterval!=null||count!=c.Length||count!=(ale?7:6)||
            (!ale&&rule.Layer!=V4)||ale&&!Has(AppId,ByteBlob,x=>x!=0)||
            !Has(Protocol,U8,x=>x==6)||!Has(RemotePort,U16,x=>x==22)||!Has(InterfaceIndex,U32,x=>x is >0 and <=int.MaxValue)||
            !Has(LocalPort,U16,x=>x is >=1024 and <=65535)||
            !Has(LocalAddress,U32,x=>x<=uint.MaxValue&&SshRoute.IsSource(ProtectedMesh.Dotted((uint)x)))||
            !Has(RemoteAddress,U32,x=>x<=uint.MaxValue&&SshRoute.IsHost(ProtectedMesh.Dotted((uint)x)))||
            c.Single(x=>x.Field==LocalAddress).Data.Value==c.Single(x=>x.Field==RemoteAddress).Data.Value)
            throw new InvalidDataException("SSH 过滤条件不完整。");
    }
    internal void SessionSockets(int tun,TunnelPlan plan,Adapter physical,string verifiedImage,SshGrant? grant)
    {
        void ReplaceFor(IntPtr core,IntPtr app)
        {
            var standard=Rules(tun,IPAddress.Parse(plan.Endpoint),plan.First.Port,plan.Mesh,plan.Selective?physical.Index:0,core)
                .Concat(PrivateDenies(tun));
            Replace(grant==null?standard:standard.Concat(SshSocketRules(grant,tun,physical.Index,app)));
        }
        void Apply(IntPtr core)
        {
            if(grant==null)ReplaceFor(core,IntPtr.Zero);
            else WithImageId(Environment.ProcessPath!,image=>ReplaceFor(core,image));
        }
        if(plan.Selective)WithImageId(verifiedImage,Apply);else Apply(IntPtr.Zero);
    }
}
