namespace FlowRoute;

internal sealed partial class TrafficGuard
{
    // SDK fwpmu.h. The transport layer lacks application identity. At ALE
    // authorize only the verified, per-session Xray image on the physical
    // interface, keeping the TUN, DHCP and loopback paths.
    internal static readonly Guid ConnectV4=new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    internal static readonly Guid AcceptV4=new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    internal static readonly Guid AppId=new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    internal const uint SoftPermit=0x1002,ByteBlob=12;

    [DllImport("fwpuclnt.dll",ExactSpelling=true,CharSet=CharSet.Unicode)]
    private static extern uint FwpmGetAppIdFromFileName0(string path,out IntPtr blob);

    internal static void WithImageId(string path,Action<IntPtr> use)
    {
        Check(FwpmGetAppIdFromFileName0(path,out var id));
        if(id==IntPtr.Zero)throw new IOException("无法验证分流内核。");
        try
        {
            if(Marshal.ReadInt32(id) is <2 or >131072||Marshal.ReadIntPtr(id,8)==IntPtr.Zero)
                throw new InvalidDataException("分流内核标识无效。");
            use(id);
        }
        finally{FwpmFreeMemory0(ref id);}
    }

    private static IEnumerable<GuardRule> AppScope(int tun,int directIndex,IntPtr id)
    {
        var image=new Condition(AppId,Equal,ByteBlob,0);
        image.Data.Value=(ulong)id.ToInt64();
        foreach(uint proto in new uint[]{6,17})
        {
            // A soft permit wins only inside our own dynamic sublayer.
            // Never set CLEAR_ACTION_RIGHT or create a Windows Firewall rule.
            yield return new(ConnectV4,[image,new(Protocol,Equal,U8,proto),
                new(InterfaceIndex,Equal,U32,(uint)directIndex)],CoreOnly:true);
            var outside=new List<Condition>{
                new(Flags,NoneSet,U32,1),new(Protocol,Equal,U8,proto),
                new(InterfaceIndex,NotEqual,U32,(uint)tun)};
            if(proto==17)outside.Add(new(LocalPort,NotEqual,U16,68)); // transport restricts DHCP to port 67
            yield return new(ConnectV4,outside.ToArray());
            yield return new(AcceptV4,outside.ToArray());
        }
    }

    internal static Filter Definition(GuardRule rule,Guid sub,IntPtr name,uint count,IntPtr pointer)
    {
        if((rule.LookupOnly||rule.ServicePort!=0)&&!rule.SshOnly)throw new InvalidDataException("缺少查询限制。");
        if(rule.SshOnly)CheckSshPermit(rule,count);
        if(rule.CoreOnly&&(rule.Layer!=ConnectV4||count!=3||rule.Conditions.Length!=3||
            !rule.Conditions.Any(c=>c.Field==AppId&&c.Match==Equal&&c.Data.Type==ByteBlob&&c.Data.Value!=0)||
            !rule.Conditions.Any(c=>c.Field==InterfaceIndex&&c.Match==Equal&&c.Data.Type==U32&&c.Data.Value is >0 and <=int.MaxValue)||
            !rule.Conditions.Any(c=>c.Field==Protocol&&c.Match==Equal&&c.Data.Type==U8&&c.Data.Value is 6 or 17)))
            throw new InvalidDataException("无效的分流程序过滤条件。");
        return new Filter{Key=Guid.NewGuid(),Name=name,Layer=rule.Layer,SubLayer=sub,
            Action=rule.CoreOnly||rule.SshOnly?SoftPermit:Block,Count=count,Conditions=pointer,
            Weight=rule.SshOnly?new(){Type=U8,Value=15}:rule.Layer==ConnectV4||rule.Layer==AcceptV4?new(){Type=U8,Value=rule.CoreOnly?15ul:1ul}:default};
    }

    internal void Selective(int tun,TunnelPlan plan,int physical,string verifiedImage)
    {
        if(!plan.Selective)throw new InvalidOperationException();
        WithImageId(verifiedImage,id=>Replace(Rules(tun,IPAddress.Parse(plan.Endpoint),plan.First.Port,physical,id).Concat(PrivateDenies(tun)).Concat(plan.LocalLink?DirectDenies(tun):[]),tun));
    }
}
