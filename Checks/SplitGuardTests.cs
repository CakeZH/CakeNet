using FlowRoute;
using System.Net;
using System.Runtime.InteropServices;
using Guard=FlowRoute.TrafficGuard;

internal static partial class Checks
{
    // Check the exact SDK records without registering or changing live filters.
    private static void SplitGuardTests(NetworkView net)
    {
        // Independent Windows SDK fwpmu.h reference values. Do not derive
        // these from the production definitions being tested.
        Assert(Guard.AppId==new Guid(0xd78e1e87,0x8644,0x4ea5,0x94,0x37,0xd8,0x09,0xec,0xef,0xc9,0x71)&&
            Guard.ConnectV4==new Guid(0xc38d57d1,0x05a7,0x4c33,0x90,0x4f,0x7f,0xbc,0xee,0xe6,0x0e,0x82)&&
            Guard.AcceptV4==new Guid(0xe1cd9fe7,0xf4b5,0x4273,0x96,0xc0,0x59,0x2e,0x48,0x7b,0x86,0x50)&&
            Guard.ByteBlob==12&&Guard.SoftPermit==0x1002,"Windows SDK application identity, ALE layers and soft permit constants");
        var uplink=TunnelPlan.Base(net);
        Assert(TunnelPlan.SameUplink(uplink,net.Adapters,net.Routes)&&
            !TunnelPlan.SameUplink(uplink,[uplink with{Index=9}],net.Routes)&&
            !TunnelPlan.SameUplink(uplink,[uplink with{Online=false}],net.Routes)&&
            !TunnelPlan.SameUplink(uplink,net.Adapters,[])&&
            !TunnelPlan.SameUplink(uplink,net.Adapters,[..net.Routes,new("198.19.0.0/16","other",8,0,0,"",false)]),
            "selective session requires the original online physical interface and no mapping conflict");
        var node=IPAddress.Parse("203.0.113.2");
        var sub=Guid.NewGuid();
        Assert(Marshal.OffsetOf<Guard.Filter>("Weight").ToInt64()==96&&
            Guard.Rules().Concat(Guard.Rules(55,node,8443)).All(r=>!r.CoreOnly&&
                Guard.Definition(r,sub,0,(uint)r.Conditions.Length,0).Weight.Type==0),
            "full and locked filters remain block-only with automatic WFP weights");
        Guard.WithImageId(Environment.ProcessPath!,id=>{
            var blob=Marshal.PtrToStringUni(Marshal.ReadIntPtr(id,8));
            Assert(blob!=null&&blob.EndsWith("\\"+Path.GetFileName(Environment.ProcessPath),StringComparison.OrdinalIgnoreCase),
                "native Windows image ID resolves the exact test process");
            Guard.GuardRule[] Rules(int nic,IntPtr image)=>Guard.Rules(55,node,8443,null,nic,image).ToArray();
            var split=Rules(80,id);
            var allow=split.Where(r=>r.CoreOnly).ToArray();
            int passes=0;
            foreach(var r in split)Guard.NativeConditions(r,(pointer,n)=>{
                var f=Guard.Definition(r,sub,0,n,pointer);
                if(!r.CoreOnly)
                {
                    if(f.Action!=Guard.Block)throw new Exception("unsafe WFP action");
                    return;
                }
                var conditions=Enumerable.Range(0,(int)n).Select(i=>Marshal.PtrToStructure<Guard.Condition>(pointer+40*i)).ToArray();
                if(f.Layer==Guard.ConnectV4&&f.Action==Guard.SoftPermit&&f.Weight.Type==Guard.U8&&f.Weight.Value==15&&
                    conditions.Length==3&&conditions.All(c=>c.Match==Guard.Equal)&&
                    conditions.Any(c=>c.Field==Guard.AppId&&c.Data.Type==Guard.ByteBlob&&c.Data.Value==(ulong)id)&&
                    conditions.Any(c=>c.Field==Guard.InterfaceIndex&&c.Data.Value==80)&&
                    conditions.Any(c=>c.Field==Guard.Protocol&&c.Data.Value is 6 or 17))passes++;
            });
            Assert(passes==2&&allow.Length==2&&split.Count(r=>!r.CoreOnly&&r.Layer==Guard.ConnectV4)==2&&
                split.Count(r=>!r.CoreOnly&&r.Layer==Guard.AcceptV4)==2,"two scoped soft permits, other external ALE connections and unsolicited inbound blocked");
            Invalid(()=>Rules(55,id),"tunnel cannot be the exception interface");
            Invalid(()=>Rules(80,0),"local routing requires a Windows image ID");
            Invalid(()=>Guard.Definition(allow[0] with{Layer=Guard.AcceptV4},sub,0,3,0),"no inbound app permit");
            Invalid(()=>Guard.Definition(allow[0] with{Conditions=[]},sub,0,3,0),"no empty app permit");
            Assert(split.Count(r=>r.Layer==Guard.V4&&r.Conditions.Any(c=>c.Field==Guard.RemotePort&&c.Match==Guard.Equal&&c.Data.Value is 53 or 853))==4&&
                split.Count(r=>r.RemoteMask?.Contains(0xc6130001)==true)==2&&split.Count(r=>r.RemoteMask?.Contains(0x64400001)==true)==2&&
                split.Count(r=>r.Layer==Guard.V6)==Guard.Rules().Count(r=>r.Layer==Guard.V6),
                "selective transport protection keeps DNS, CGNAT, temporary mappings and IPv6 blocked");
        });
    }
}
