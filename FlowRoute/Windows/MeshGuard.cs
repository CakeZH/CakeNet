namespace FlowRoute;

internal sealed partial class TrafficGuard
{
    // Windows SDK fwpmu.h. Transport layers support interface index, flags, local/remote
    // addresses and ports. FWP_V4_ADDR_AND_MASK consists of two host-order UINT32s.
    internal static readonly Guid LocalAddress=new("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957");
    internal const uint V4MaskType=256;
    [StructLayout(LayoutKind.Sequential)]
    internal readonly struct IpMask(uint address,int bits)
    {
        internal readonly uint Address=address;
        internal readonly uint Mask=bits==0?0:uint.MaxValue<<(32-bits);
        internal bool Contains(uint value)=>(value&Mask)==Address;
    }
}
