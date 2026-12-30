namespace FlowRoute;

// Independent from SSH and one-name DNS lookups. The desktop reserves each
// source port exclusively before this lease and until after its removal.
internal sealed record DirectSocket(string Target,string Source,int Index,int LocalPort,int RemotePort)
{
    internal const int DevicePort=48531,Maximum=32;
    internal static readonly int[] Destinations=[80,443,8000,8080,8443,8888,9443,DevicePort];
    internal bool Valid=>SshRoute.IsHost(Target)&&SshRoute.IsSource(Source)&&Target!=Source&&Index>0&&
        LocalPort is >=1024 and <=65535&&Destinations.Contains(RemotePort);
    internal bool Matches(SshRoute path)=>Valid&&path.Target==Target&&path.Source==Source&&path.Index==Index;
    internal static bool ValidSet(DirectSocket[]? sockets)=>sockets!=null&&sockets.Length<=Maximum&&
        sockets.All(s=>s is {Valid:true})&&sockets.Select(x=>(x.Source,x.LocalPort)).Distinct().Count()==sockets.Length&&
        sockets.Where(s=>s.RemotePort==DevicePort).Select(s=>s.Target).Distinct().Count()<=1;
    internal static IEnumerable<string> TcpExclusions(bool dns)
    {
        int begin=1;
        foreach(int port in Destinations.Append(22).Concat(dns?[53]:Array.Empty<int>()).Order())
        {
            if(begin<port)yield return "tcp/"+begin+"-"+(port-1);
            begin=port+1;
        }
        yield return "tcp/"+begin+"-65535";
    }
}
internal sealed partial class TrafficGuard
{
    private Dictionary<DirectSocket,RuleId[]> direct=[];
    // Xray has no way to express per-connection app and source-port leases.
    // Deny these ports independently at transport, also for Xray itself.
    internal static IEnumerable<GuardRule> DirectDenies(int tun)
    {
        foreach(var net in SshRoute.PrivateBlocks)
        foreach(var port in DirectSocket.Destinations)
            yield return new(V4,[new(Flags,NoneSet,U32,1),new(Protocol,Equal,U8,6),
                new(InterfaceIndex,NotEqual,U32,(uint)tun),new(RemotePort,Equal,U16,(uint)port)],
                RemoteMask:new IpMask(ProtectedMesh.Number(net.Address.ToString()),net.Length));
    }
    internal static IEnumerable<GuardRule> DirectRules(DirectSocket socket,int tun,int physical,IntPtr app)
    {
        if(!socket.Valid)throw new InvalidDataException("无效的互联请求。");
        var bound=new SshGrant(socket.Target,socket.Source,socket.Index,[socket.LocalPort]);
        return SshSocketRules(bound,tun,physical,app,servicePort:socket.RemotePort);
    }
    internal void DirectSockets(int tun,Adapter physical,DirectSocket[] requested)
    {
        lock(filters)
        {
            if(!DirectSocket.ValidSet(requested)||tun<=0||connectedTun!=tun||!HealthyLocked()||
                requested.Any(s=>s.Index!=physical.Index||!physical.Addresses.Contains(s.Source)))
                throw new IOException("设备直连的网络保护已变化。");
            var remove=direct.Keys.Except(requested).ToArray();
            var add=requested.Except(direct.Keys).ToArray();
            if(remove.Length+add.Length==0)return;
            void Apply(IntPtr app)
            {
                direct=Transaction(name=>{
                    var next=new Dictionary<DirectSocket,RuleId[]>(direct);
                    foreach(var old in remove)
                    {
                        foreach(var id in next[old])Check(FwpmFilterDeleteById0(handle,id.Id));
                        next.Remove(old);
                    }
                    foreach(var socket in add)
                        next.Add(socket,Install(DirectRules(socket,tun,physical.Index,app),name));
                    return next;
                });
            }
            if(add.Length==0)Apply(IntPtr.Zero);
            else WithImageId(Environment.ProcessPath!,Apply);
        }
    }
}
