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
    internal static IEnumerable<GuardRule> SshSocketRules(SshGrant grant,int tun,int uplink,IntPtr desktop,Adapter? original=null,int servicePort=0)
    {
        if(servicePort!=0&&(grant.Lookup||grant.Ports.Length!=1||!DirectSocket.Destinations.Contains(servicePort))||!grant.Valid||desktop==IntPtr.Zero||grant.Index!=uplink||uplink==tun||tun<=0||
           grant.Lookup&&(original==null||original.Index!=uplink||!original.Addresses.Contains(grant.Source)||
               !SshLanDns.Addresses(original).Contains(grant.Target)))
            throw new InvalidDataException("无效的 SSH 连接。");
        var image=new Condition(AppId,Equal,ByteBlob,0);
        image.Data.Value=(ulong)desktop.ToInt64();
        foreach(int port in grant.Ports)
        {
            Condition[] exact=[
                new(Protocol,Equal,U8,6),new(InterfaceIndex,Equal,U32,(uint)uplink),
                new(LocalAddress,Equal,U32,ProtectedMesh.Number(grant.Source)),new(LocalPort,Equal,U16,(uint)port),
                new(RemoteAddress,Equal,U32,ProtectedMesh.Number(grant.Target)),new(RemotePort,Equal,U16,servicePort!=0?(uint)servicePort:grant.Lookup?53u:22u)];
            yield return new(ConnectV4,[image,..exact],SshOnly:true,LookupOnly:grant.Lookup,ServicePort:servicePort);
            yield return new(V4,exact,SshOnly:true,LookupOnly:grant.Lookup,ServicePort:servicePort);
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
        if(rule.ServicePort!=0&&(rule.LookupOnly||!DirectSocket.Destinations.Contains(rule.ServicePort))||rule.CoreOnly||rule.RemoteMask!=null||rule.ProtocolInterval!=null||count!=c.Length||count!=(ale?7:6)||
            (!ale&&rule.Layer!=V4)||ale&&!Has(AppId,ByteBlob,x=>x!=0)||
            !Has(Protocol,U8,x=>x==6)||!Has(RemotePort,U16,x=>x==(rule.ServicePort!=0?(uint)rule.ServicePort:rule.LookupOnly?53u:22u))||!Has(InterfaceIndex,U32,x=>x is >0 and <=int.MaxValue)||
            !Has(LocalPort,U16,x=>x is >=1024 and <=65535)||
            !Has(LocalAddress,U32,x=>x<=uint.MaxValue&&SshRoute.IsSource(ProtectedMesh.Dotted((uint)x)))||
            !Has(RemoteAddress,U32,x=>x<=uint.MaxValue&&SshRoute.IsHost(ProtectedMesh.Dotted((uint)x)))||
            c.Single(x=>x.Field==LocalAddress).Data.Value==c.Single(x=>x.Field==RemoteAddress).Data.Value)
            throw new InvalidDataException("SSH 过滤条件不完整。");
    }
    internal readonly record struct SocketBinding(string Target,string Source,int Index,int Port,bool Lookup)
    {
        internal SshGrant Single()=>new(Target,Source,Index,[Port],Lookup);
    }
    internal static (SocketBinding[] Remove,SocketBinding[] Add) SocketChanges(IEnumerable<SocketBinding> current,SshGrant? grant)
    {
        if(grant is {Valid:false})throw new InvalidDataException("无效的 SSH 连接。");
        var wanted=grant==null?Array.Empty<SocketBinding>():grant.Ports
            .Select(p=>new SocketBinding(grant.Target,grant.Source,grant.Index,p,grant.Lookup)).ToArray();
        var previous=current.ToArray();
        return (previous.Except(wanted).ToArray(),wanted.Except(previous).ToArray());
    }
    // Changes at ALE can trigger reauthorization. Never tear down the base
    // protection, Xray permits or another live socket for an SSH connection.
    internal void SessionSockets(int tun,Adapter physical,SshGrant? grant,bool lookup)
    {
        lock(filters)
        {
            if(tun<=0||connectedTun!=tun||!HealthyLocked()||grant!=null&&(grant.Index!=physical.Index||grant.Lookup!=lookup))
                throw new IOException("内网通道的网络保护已变化。");
            var (remove,add)=SocketChanges(sockets.Keys.Where(k=>k.Lookup==lookup),grant);
            if(remove.Length==0&&add.Length==0)return;
            void Apply(IntPtr app)
            {
                sockets=Transaction(name=>{
                    var next=new Dictionary<SocketBinding,RuleId[]>(sockets);
                    foreach(var socket in remove)
                    {
                        foreach(var id in next[socket])Check(FwpmFilterDeleteById0(handle,id.Id));
                        next.Remove(socket);
                    }
                    foreach(var socket in add)
                        next.Add(socket,Install(SshSocketRules(socket.Single(),tun,physical.Index,app,physical),name));
                    return next;
                });
            }
            if(add.Length==0)Apply(IntPtr.Zero);
            else WithImageId(Environment.ProcessPath!,Apply);
        }
    }
}
