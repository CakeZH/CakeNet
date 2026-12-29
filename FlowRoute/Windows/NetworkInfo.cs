namespace FlowRoute;

internal sealed record Adapter(string Id,string Name,string Description,string Kind,bool Online,int Index,string[] Addresses,string[] Dns);
internal sealed record RouteInfo(string Network,string Nic,int Index,int Metric,int InterfaceMetric,string Gateway,bool Local)
{
    public int Total => Metric + InterfaceMetric;
}
internal sealed record NetworkView(Adapter[] Adapters,RouteInfo[] Routes,int[] Ports,bool V2Running,string Proxy,bool AutoConfig,bool Managed);

internal static class Networks
{
    internal static string Key(NetworkInterface nic) => "nic:" + nic.Id.ToLowerInvariant();
    internal static NetworkInterface? Get(string id) => NetworkInterface.GetAllNetworkInterfaces()
        .FirstOrDefault(n=>Key(n).Equals(id,StringComparison.OrdinalIgnoreCase) && n.OperationalStatus == OperationalStatus.Up);
    internal static Adapter[] Adapters()
    {
        var list = new List<Adapter>();
        foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
        {
            if(n.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            try
            {
                var p = n.GetIPProperties();
                int index = n.Supports(NetworkInterfaceComponent.IPv4) ? p.GetIPv4Properties().Index : p.GetIPv6Properties().Index;
                var addresses = p.UnicastAddresses.Where(a=>!a.Address.IsIPv6LinkLocal).Select(a=>a.Address.ToString()).ToArray();
                string kind = n.NetworkInterfaceType switch {
                    NetworkInterfaceType.Wireless80211=>"wifi",
                    NetworkInterfaceType.Tunnel or NetworkInterfaceType.Ppp=>"vpn",
                    _ => Regex.IsMatch(n.Name+" "+n.Description,@"(vpn|tun|tap|virtual|tailscale|wireguard|utun|wintun|zerotier|anyconnect|sangfor|secure client|clash|xray|forti|zscaler|panGP|深信服)",RegexOptions.IgnoreCase) || (int)n.NetworkInterfaceType==53 ? "vpn":"wired"
                };
                list.Add(new(Key(n),n.Name,n.Description,kind,n.OperationalStatus==OperationalStatus.Up,index,addresses,
                    p.DnsAddresses.Select(ip=>ip.ToString()).ToArray()));
            }
            catch(NetworkInformationException){ }
        }
        return list.OrderByDescending(x=>x.Online).ThenBy(x=>x.Kind!="vpn").ThenBy(x=>x.Name).ToArray();
    }
    internal static NetworkView Snapshot()
    {
        var nics=Adapters();
        var manual=ProxySettings.Read();
        var ports = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()
            .Where(x=>x.Address.Equals(IPAddress.Loopback)||x.Address.Equals(IPAddress.Any))
            .Select(x=>x.Port).Distinct().ToArray();
        return new(nics,Routes.Read(nics),ports,Apps.Running("v2rayN"),manual.Summary,manual.Auto,manual.Managed);
    }
}

// Windows SDK, netioapi.h. Native DWORDs and SOCKADDR_INETs are aligned for x64.
internal static class Routes
{
    [DllImport("iphlpapi.dll")] private static extern uint GetIpForwardTable2(ushort family,out IntPtr table);
    [DllImport("iphlpapi.dll")] private static extern void FreeMibTable(IntPtr table);
    [DllImport("iphlpapi.dll")] private static extern uint GetIpInterfaceEntry(IntPtr row);
    [DllImport("iphlpapi.dll")] private static extern uint GetBestInterfaceEx(byte[] dest,out uint index);
    internal static int BestIndex(IPAddress ip)
    {
        byte[] addr = new byte[28];
        addr[0] = (byte)ip.AddressFamily;
        ip.GetAddressBytes().CopyTo(addr,ip.AddressFamily==AddressFamily.InterNetwork ? 4 : 8);
        return GetBestInterfaceEx(addr,out uint idx)==0 ? (int)idx : -1;
    }
    private static IPAddress? ReadAddress(IntPtr p)
    {
        int family = Marshal.ReadInt16(p);
        if(family is not (2 or 23)) return null;
        byte[] b = new byte[family==2?4:16];
        Marshal.Copy(p+(family==2?4:8),b,0,b.Length);
        return new(b);
    }
    internal static bool IsSimpleInterface(int idx,short family)
    {
        var mem=Marshal.AllocHGlobal(256);
        try
        {
            Marshal.Copy(new byte[256],0,mem,256);
            Marshal.WriteInt16(mem,family);
            Marshal.WriteInt32(mem,16,idx);
            return GetIpInterfaceEntry(mem)==0 && Marshal.ReadByte(mem,41)==0 && Marshal.ReadByte(mem,42)==0;
        }
        finally { Marshal.FreeHGlobal(mem); }
    }
    private static int Metric(int idx,short family)
    {
        var mem=Marshal.AllocHGlobal(256);
        try
        {
            Marshal.Copy(new byte[256],0,mem,256);
            Marshal.WriteInt16(mem,family);
            Marshal.WriteInt32(mem,16,idx);
            return GetIpInterfaceEntry(mem)==0 ? Marshal.ReadInt32(mem,148) : 0;
        }
        finally { Marshal.FreeHGlobal(mem); }
    }
    internal static RouteInfo[] Read(Adapter[] adapters)
    {
        if (GetIpForwardTable2(0,out var t)!=0) return [];
        var routes=new List<RouteInfo>();
        var metrics=new Dictionary<(int,short),int>();
        try
        {
            var n=Marshal.ReadInt32(t);
            for(int i=0;i<n;i++)
            {
                IntPtr row=t+8+104*i;
                int idx=Marshal.ReadInt32(row,8);
                var nic=adapters.FirstOrDefault(a=>a.Index==idx && a.Online);
                if(nic==null) continue;
                var dest=ReadAddress(row+12);
                if(dest==null || dest.IsIPv6Multicast || dest.GetAddressBytes()[0]==224 || dest.Equals(IPAddress.Broadcast)) continue;
                int len=Marshal.ReadByte(row,40);
                short family=(short)dest.AddressFamily;
                if(!metrics.TryGetValue((idx,family),out var metric)) metrics[(idx,family)]=metric=Metric(idx,family);
                routes.Add(new($"{dest}/{len}",nic.Id,idx,Marshal.ReadInt32(row,84),metric,
                    ReadAddress(row+44)?.ToString()??"",Marshal.ReadInt32(row,88)==2));
            }
            return routes.OrderBy(r=>r.Network).ThenBy(r=>r.Total).ToArray();
        }
        finally { FreeMibTable(t); }
    }
}
internal static class ProcessMap
{
    internal static bool RecognizedCore(int pid)
    {
        if(pid<1)return false;
        try
        {
            using var owner=Process.GetProcessById(pid);
            return owner.ProcessName.ToLowerInvariant() is "xray" or "v2ray" or "sing-box" or "mihomo" or "clash" or "v2rayn";
        }
        catch{return false;}
    }
    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(IntPtr table,ref int size,bool sort,int family,int cls,int reserved);
    internal static int Owner(int sourcePort,int serverPort=0)
    {
        int size=0;
        int kind=serverPort==0?3:4;
        GetExtendedTcpTable(IntPtr.Zero,ref size,false,2,kind,0);
        for(int retry=0;retry<3 && size is >0 and <64_000_000;retry++)
        {
            int capacity=size;
            IntPtr data=Marshal.AllocHGlobal(capacity);
            try
            {
                uint result=GetExtendedTcpTable(data,ref size,false,2,kind,0);
                if(result==122) continue;
                if(result!=0) break;
                int count=Math.Min(Marshal.ReadInt32(data),(capacity-4)/24);
                for(int i=0;i<count;i++)
                {
                    var row=data+4+24*i;
                    int port=(ushort)IPAddress.NetworkToHostOrder(Marshal.ReadInt16(row,8));
                    if(port!=sourcePort) continue;
                    if(serverPort==0)
                    {
                        if (Marshal.ReadInt32(row,4) is not (0 or 0x0100007f)) continue;
                    }
                    else if((ushort)IPAddress.NetworkToHostOrder(Marshal.ReadInt16(row,16))!=serverPort ||
                            Marshal.ReadInt32(row,12)!=0x0100007f || Marshal.ReadInt32(row,4)!=0x0100007f) continue;
                    return Marshal.ReadInt32(row,20);
                }
            }
            finally { Marshal.FreeHGlobal(data); }
        }
        return -1;
    }
    internal static string? PathFor(int pid)
    {
        if(pid<1) return null;
        try { using var p=Process.GetProcessById(pid); return p.MainModule?.FileName; }
        catch { return null; }
    }
}
internal static class NameLookup
{
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    private struct Request
    {
        public uint Version;
        [MarshalAs(UnmanagedType.LPWStr)] public string Name;
        public ushort Type;
        public ulong Flags;
        public IntPtr ServerList;
        public uint Index;
        public IntPtr Callback, Context;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Result
    {
        public uint Version,Status;
        public ulong Options;
        public IntPtr Records,Reserved;
    }
    [DllImport("dnsapi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] private static extern int DnsQueryEx(ref Request r,ref Result result,IntPtr cancel);
    [DllImport("dnsapi.dll")] private static extern void DnsFree(IntPtr p,int type);
    private static readonly SemaphoreSlim Gate=new(12);
    private static List<IPAddress> Lookup(string host,uint index,ushort type)
    {
        Request request=new(){ Version=1, Name=host, Type=type, Flags=0x8, Index=index };
        Result result=new(){ Version=1 };
        var addrs=new List<IPAddress>();
        try
        {
            if(DnsQueryEx(ref request,ref result,IntPtr.Zero)!=0 || result.Status!=0) return addrs;
            for(var ptr=result.Records;ptr!=IntPtr.Zero;ptr=Marshal.ReadIntPtr(ptr))
            {
                if(Marshal.ReadInt16(ptr,16)!=type) continue;
                byte[] bytes=new byte[type==1?4:16];
                if(Marshal.ReadInt16(ptr,18)<bytes.Length) continue;
                Marshal.Copy(ptr+32,bytes,0,bytes.Length);
                addrs.Add(new IPAddress(bytes));
            }
            return addrs;
        }
        finally { if(result.Records!=IntPtr.Zero) DnsFree(result.Records,1); }
    }
    private static async Task<List<IPAddress>> LookupAsync(string host,int index,ushort type,CancellationToken token)
    {
        await Gate.WaitAsync(token);
        try { return await Task.Run(()=>Lookup(host,(uint)index,type)); }
        finally { Gate.Release(); }
    }
    internal static async Task<IPAddress[]> Resolve(string host,int index,CancellationToken token)
    {
        if(Targets.TryIp(host,out var addr)) return [addr];
        if(index<=0) return await Dns.GetHostAddressesAsync(host,token);
        var results=await Task.WhenAll(LookupAsync(host,index,1,token),LookupAsync(host,index,28,token)).WaitAsync(token);
        var ips=results.SelectMany(x=>x).Distinct().ToArray();
        if (ips.Length==0) throw new IOException("指定网卡未解析到该域名。");
        return ips;
    }
}
