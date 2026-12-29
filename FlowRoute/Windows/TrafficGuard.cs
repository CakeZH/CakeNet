using System.Buffers.Binary;
using Microsoft.Win32.SafeHandles;

namespace FlowRoute;

// The supervisor owns a second dynamic WFP session. Locked profiles only
// block. Once healthy, split routing and confirmed SSH sockets can use
// soft permits inside this sublayer. All changes are atomic and temporary.
internal sealed partial class TrafficGuard:IDisposable
{
    internal static readonly Guid V4=new("09e61aea-d214-46e2-9b21-b26b0b2f28c8");
    internal static readonly Guid V6=new("e1735bde-013f-4655-b351-a49e15762df0");
    internal static readonly Guid Flags=new("632ce23b-5167-435c-86d7-e903684aa80c");
    internal static readonly Guid InterfaceIndex=new("667fd755-d695-434a-8af5-d3835a1259bc");
    internal static readonly Guid Protocol=new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    internal static readonly Guid RemoteAddress=new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    internal static readonly Guid RemotePort=new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    internal static readonly Guid LocalPort=new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    internal const uint Equal=0,Greater=1,Less=2,Between=5,NoneSet=8,NotEqual=10,U8=1,U16=2,U32=3,RangeType=258,Block=0x1001;
    [StructLayout(LayoutKind.Sequential)]
    internal struct Number {public uint Type; public ulong Value;}
    [StructLayout(LayoutKind.Sequential)]
    internal struct Condition
    {
        public Guid Field;
        public uint Match;
        public Number Data;
        public Condition(Guid field,uint match,uint type,uint value)
            {Field=field;Match=match;Data=new(){Type=type,Value=value};}
    }
    [StructLayout(LayoutKind.Sequential)]
    internal struct Interval
    {
        public Number Low,High;
        public Interval(byte low,byte high)
        {
            Low=new(){Type=U8,Value=low};High=new(){Type=U8,Value=high};
        }
    }
    internal sealed record GuardRule(Guid Layer,Condition[] Conditions,Interval? ProtocolInterval=null,IpMask? RemoteMask=null,bool CoreOnly=false,bool SshOnly=false);
    // X64 layouts from Windows SDK fwpmtypes.h. Unspecified fields are zero initialized.
    [StructLayout(LayoutKind.Explicit,Size=72)]
    internal struct Session
    {
        [FieldOffset(0)]public Guid Key;
        [FieldOffset(32)]public uint Flags;
        [FieldOffset(36)]public uint Wait;
    }
    [StructLayout(LayoutKind.Explicit,Size=72)]
    internal struct SubLayer
    {
        [FieldOffset(0)]public Guid Key;
        [FieldOffset(16)]public IntPtr Name;
        [FieldOffset(64)]public ushort Weight;
    }
    [StructLayout(LayoutKind.Explicit,Size=200)]
    internal struct Filter
    {
        [FieldOffset(0)]public Guid Key;
        [FieldOffset(16)]public IntPtr Name;
        [FieldOffset(64)]public Guid Layer;
        [FieldOffset(80)]public Guid SubLayer;
        [FieldOffset(96)]public Number Weight;
        [FieldOffset(112)]public uint Count;
        [FieldOffset(120)]public IntPtr Conditions;
        [FieldOffset(128)]public uint Action;
    }
    private sealed class SessionHandle:SafeHandleZeroOrMinusOneIsInvalid
    {
        public SessionHandle():base(true){}
        protected override bool ReleaseHandle()=>FwpmEngineClose0(handle)==0;
    }
    [DllImport("fwpuclnt.dll",ExactSpelling=true)]private static extern uint FwpmEngineOpen0(IntPtr server,uint auth,IntPtr identity,ref Session session,out SessionHandle handle);
    [DllImport("fwpuclnt.dll",ExactSpelling=true)]private static extern uint FwpmEngineClose0(IntPtr handle);
    [DllImport("fwpuclnt.dll",ExactSpelling=true)]private static extern uint FwpmTransactionBegin0(SessionHandle engine,uint flags);
    [DllImport("fwpuclnt.dll",ExactSpelling=true)]private static extern uint FwpmTransactionCommit0(SessionHandle engine);
    [DllImport("fwpuclnt.dll",ExactSpelling=true)]private static extern uint FwpmTransactionAbort0(SessionHandle engine);
    [DllImport("fwpuclnt.dll",ExactSpelling=true)]private static extern uint FwpmSubLayerAdd0(SessionHandle engine,ref SubLayer sub,IntPtr security);
    [DllImport("fwpuclnt.dll",ExactSpelling=true)]private static extern uint FwpmFilterAdd0(SessionHandle engine,ref Filter filter,IntPtr security,out ulong id);
    [DllImport("fwpuclnt.dll",ExactSpelling=true)]private static extern uint FwpmFilterDeleteById0(SessionHandle engine,ulong id);
    [DllImport("fwpuclnt.dll",ExactSpelling=true)]private static extern uint FwpmFilterGetById0(SessionHandle engine,ulong id,out IntPtr filter);
    [DllImport("fwpuclnt.dll",ExactSpelling=true)]private static extern void FwpmFreeMemory0(ref IntPtr data);

    internal static IEnumerable<GuardRule> Rules(int tun=0,IPAddress? remote=null,int port=0,ProtectedMesh? mesh=null,int directIndex=0,IntPtr coreId=default)
    {
        bool connected=tun>0;
        if(connected&&(remote?.AddressFamily!=AddressFamily.InterNetwork||port is <1 or >65535))
            throw new InvalidDataException("节点出口无效。");
        if(mesh?.Peers.Length==0)mesh=null;
        if(directIndex!=0||coreId!=IntPtr.Zero)
        {
            if(!connected||directIndex<=0||directIndex==tun||directIndex==mesh?.Index||coreId==IntPtr.Zero)
                throw new InvalidDataException("本地出口无效。");
            foreach(var filter in AppScope(tun,directIndex,coreId,mesh))yield return filter;
        }
        if(mesh!=null)
        {
            if(!connected||mesh.Index==tun||mesh.Index<=0||!MeshSnapshot.IsAddress(mesh.Local)||
               mesh.Peers.Any(p=>!MeshSnapshot.IsAddress(p)||p==mesh.Local))
                throw new InvalidDataException("Tailscale 专用网卡无效。");
            foreach(var deny in MeshRules(mesh))yield return deny;
        }
        foreach(bool v6 in new[]{false,true})
        {
            Guid layer=v6?V6:V4;
            uint client=v6?546u:68u;
            var common=new List<Condition>{new(Flags,NoneSet,U32,1)}; // FWP_CONDITION_FLAG_IS_LOOPBACK
            if(connected&&!v6)common.Add(new(InterfaceIndex,NotEqual,U32,(uint)tun));
            // Block all other IP protocols outside the tunnel, including ICMP echo. IPv6
            // neighbor discovery (ICMPv6 types 133..137) is needed to maintain the local link.
            yield return new(layer,common.ToArray(),new Interval(0,5));
            yield return new(layer,common.ToArray(),new Interval(7,16));
            if(v6)
            {
                yield return new(layer,common.ToArray(),new Interval(18,57));
                yield return new(layer,common.ToArray(),new Interval(59,255));
                // FWPM_CONDITION_ICMP_TYPE aliases IP_LOCAL_PORT in the Windows SDK.
                yield return new(layer,[..common,new(Protocol,Equal,U8,58),new(LocalPort,Less,U16,133)]);
                yield return new(layer,[..common,new(Protocol,Equal,U8,58),new(LocalPort,Greater,U16,137)]);
            }
            else yield return new(layer,common.ToArray(),new Interval(18,255));
            foreach(uint protocol in new uint[]{6,17})
            {
                var basis=new List<Condition>(common){new(Protocol,Equal,U8,protocol)};
                // The separate mesh denies bind this one local IP to one adapter, one peer set
                // and non-DNS traffic only. Never extend the physical-interface exception.
                if(!v6&&mesh!=null)basis.Add(new(LocalAddress,NotEqual,U32,ProtectedMesh.Number(mesh.Local)));
                if(protocol==17)
                {
                    // Keep DHCP renewals possible, but never exempt a different destination port.
                    yield return new(layer,[..basis,new(LocalPort,Equal,U16,client),new(RemotePort,NotEqual,U16,v6?547u:67u)]);
                    basis.Add(new(LocalPort,NotEqual,U16,client));
                }
                if(!connected||v6)yield return new(layer,basis.ToArray());
                else if(directIndex>0)
                {
                    // ALE matches the originating binary. These transport-layer
                    // constraints remain in effect even on previously open sockets.
                    foreach(uint dns in new uint[]{53,853})
                        yield return new(layer,[..basis,new(RemotePort,Equal,U16,dns)]);
                    yield return new(layer,basis.ToArray(),RemoteMask:new IpMask(ProtectedMesh.Start,10));
                    yield return new(layer,basis.ToArray(),RemoteMask:new IpMask(0xc6130000,16));
                }
                else
                {
                    uint ip=BinaryPrimitives.ReadUInt32BigEndian(remote!.GetAddressBytes());
                    yield return new(layer,[..basis,new(RemoteAddress,NotEqual,U32,ip)]);
                    yield return new(layer,[..basis,new(RemotePort,NotEqual,U16,(uint)port)]);
                }
            }
        }
    }
    private readonly Guid sub=Guid.NewGuid();
    private readonly SessionHandle handle;
    private (ulong Id,uint Action,Guid Layer)[] ids=[];
    private static void Check(uint error)
    {
        if(error!=0)throw new IOException($"Windows 网络保护不可用（{error:X8}）。");
    }
    internal TrafficGuard()
    {
        if(!Environment.Is64BitProcess||Marshal.SizeOf<Condition>()!=40)throw new PlatformNotSupportedException();
        var session=new Session{Key=Guid.NewGuid(),Flags=1,Wait=3000}; // FWPM_SESSION_FLAG_DYNAMIC
        Check(FwpmEngineOpen0(IntPtr.Zero,10,IntPtr.Zero,ref session,out handle));
        try{Lock();}
        catch{handle.Dispose();throw;}
    }
    internal void Lock()=>Replace(Rules().Concat(PrivateDenies(0)));
    internal void Connect(int tun,IPAddress remote,int port,ProtectedMesh? mesh=null)=>Replace(Rules(tun,remote,port,mesh).Concat(PrivateDenies(tun)));
    // Both pointers must stay valid until FwpmFilterAdd0 has copied all conditions.
    internal static void NativeConditions(GuardRule rule,Action<IntPtr,uint> use)
    {
        GCHandle limits=default,memory=default;
        try
        {
            var conditions=rule.Conditions;
            if(rule.ProtocolInterval is Interval range)
            {
                limits=GCHandle.Alloc(range,GCHandleType.Pinned);
                var test=new Condition(Protocol,Between,RangeType,0);
                test.Data.Value=(ulong)limits.AddrOfPinnedObject().ToInt64();
                conditions=[..conditions,test];
            }
            if(rule.RemoteMask is IpMask mask)
            {
                if(limits.IsAllocated)throw new InvalidDataException("过滤条件无效。");
                limits=GCHandle.Alloc(mask,GCHandleType.Pinned);
                var test=new Condition(RemoteAddress,Equal,V4MaskType,0);
                test.Data.Value=(ulong)limits.AddrOfPinnedObject().ToInt64();
                conditions=[..conditions,test];
            }
            memory=GCHandle.Alloc(conditions,GCHandleType.Pinned);
            use(memory.AddrOfPinnedObject(),(uint)conditions.Length);
        }
        finally
        {
            if(memory.IsAllocated)memory.Free();
            if(limits.IsAllocated)limits.Free();
        }
    }
    private readonly object filters=new();
    private void Replace(IEnumerable<GuardRule> rules)
    {
        lock(filters)ReplaceLocked(rules);
    }
    private void ReplaceLocked(IEnumerable<GuardRule> rules)
    {
        Check(FwpmTransactionBegin0(handle,0));
        var added=new List<(ulong Id,uint Action,Guid Layer)>();
        var name=Marshal.StringToHGlobalUni("CakeNet · Temporary network protection");
        try
        {
            if(ids.Length==0)
            {
                var layer=new SubLayer{Key=sub,Name=name,Weight=0x8200};
                Check(FwpmSubLayerAdd0(handle,ref layer,IntPtr.Zero));
            }
            foreach(var id in ids)Check(FwpmFilterDeleteById0(handle,id.Id));
            foreach(var rule in rules)
            {
                NativeConditions(rule,(pointer,count)=>{
                    var filter=Definition(rule,sub,name,count,pointer);
                    Check(FwpmFilterAdd0(handle,ref filter,IntPtr.Zero,out var id));
                    added.Add((id,filter.Action,rule.Layer));
                });
            }
            Check(FwpmTransactionCommit0(handle));
            ids=added.ToArray();
        }
        catch{FwpmTransactionAbort0(handle);throw;}
        finally{Marshal.FreeHGlobal(name);}
    }
    internal bool Healthy()
    {
        lock(filters)return HealthyLocked();
    }
    private bool HealthyLocked()
    {
        foreach(var id in ids)
        {
            if(FwpmFilterGetById0(handle,id.Id,out var ptr)!=0||ptr==IntPtr.Zero)return false;
            try
            {
                var filter=Marshal.PtrToStructure<Filter>(ptr);
                if(filter.SubLayer!=sub||filter.Action!=id.Action||filter.Layer!=id.Layer||filter.Count==0)return false;
            }
            finally{FwpmFreeMemory0(ref ptr);}
        }
        return ids.Length>0;
    }
    public void Dispose()=>handle.Dispose();
}
