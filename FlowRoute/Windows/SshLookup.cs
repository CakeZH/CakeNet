namespace FlowRoute;

// Explicitly initiated by the user. No hostname lookup on save, startup,
// refresh, SSH connect or reconnect. The elevated process only sees IPv4.
internal static class SshLookup
{
    internal const uint CacheOnly=0x10;
    // DNS_QUERY_NO_NETBT | DNS_QUERY_NO_MULTICAST | DNS_QUERY_TREAT_AS_FQDN
    private const uint Exact=0x80|0x800|0x1000;
    internal static uint Options(bool protectedMode)=>Exact|(protectedMode?CacheOnly:0);
    internal sealed record Answer(string Name,string Value,bool Alias=false);
    [StructLayout(LayoutKind.Sequential)]
    internal struct Header
    {
        public IntPtr Next,Name;
        public ushort Type,Length;
        public uint Flags,Ttl,Reserved;
    }
    [DllImport("dnsapi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    private static extern int DnsQuery_W(string name,ushort type,uint options,IntPtr extra,out IntPtr records,IntPtr reserved);
    [DllImport("dnsapi.dll",ExactSpelling=true)]
    private static extern void DnsFree(IntPtr data,int kind);

    private static InvalidDataException Missing(bool cacheOnly)=>new(cacheOnly?
        "代理开启时只读取本机 DNS 缓存。未找到地址。可填写已确认的内网 IPv4，或在可信内网关闭代理后获取一次。":
        "当前网络查不到这台服务器。请连上服务器所在的内网后重试，或填写管理员确认的内网 IPv4。");
    private static InvalidDataException Unsafe()=>new("没有唯一可用的内网 IPv4。请向管理员确认地址，CakeNet 不会改连其他目标。");
    private static string Name(string raw)=>raw.TrimEnd('.').ToLowerInvariant();
    internal static string Select(string host,IReadOnlyList<Answer> answers,bool cacheOnly)
    {
        // Follow only the answer chain for the exact question. Never choose
        // the first address in an ambiguous or mixed public/private reply.
        string current=SshProfile.CheckHost(host);
        var visited=new HashSet<string>();
        for(int depth=0;depth<12&&visited.Add(current);depth++)
        {
            var matches=answers.Where(r=>Name(r.Name)==current).ToArray();
            if(matches.Length==0)throw Missing(cacheOnly);
            var addresses=matches.Where(r=>!r.Alias).Select(r=>r.Value).Distinct().ToArray();
            var aliases=matches.Where(r=>r.Alias).Select(r=>Name(r.Value)).Distinct().ToArray();
            if(aliases.Length==1&&addresses.Length==0){current=SshProfile.CheckHost(aliases[0]);continue;}
            if(aliases.Length==0&&addresses.Length==1&&SshRoute.IsHost(addresses[0]))return addresses[0];
            throw Unsafe();
        }
        throw Unsafe();
    }
    internal static List<Answer> ReadRecords(IntPtr record)
    {
        List<Answer> answers=[];
        for(int n=0;record!=IntPtr.Zero;n++)
        {
            if(n>=96)throw Unsafe();
            var h=Marshal.PtrToStructure<Header>(record);
            var data=record+Marshal.SizeOf<Header>();
            record=h.Next;
            // Cached answers on Windows can have no section bits. Require
            // populated data and the exact owner chain, skip authority and
            // additional sections even if the owner happens to match.
            if((h.Flags&3)>1||h.Name==IntPtr.Zero||h.Type is not (1 or 5))continue;
            if(h.Length<(h.Type==1?4:IntPtr.Size))continue;
            string name=Marshal.PtrToStringUni(h.Name)??throw Unsafe();
            if(h.Type==1)
            {
                byte[] address=new byte[4];
                Marshal.Copy(data,address,0,4);
                answers.Add(new(name,new IPAddress(address).ToString()));
            }
            else
            {
                var alias=Marshal.ReadIntPtr(data);
                if(alias==IntPtr.Zero)throw Unsafe();
                answers.Add(new(name,Marshal.PtrToStringUni(alias)??throw Unsafe(),true));
            }
        }
        return answers;
    }
    internal static Task<string> Resolve(SshProfile profile,bool cacheOnly)
    {
        string host=profile.Checked().Host;
        if(SshRoute.IsHost(host))throw Unsafe();
        return Task.Run(()=>
        {
            IntPtr result=IntPtr.Zero;
            try
            {
                if(DnsQuery_W(host+".",1,Options(cacheOnly),IntPtr.Zero,out result,IntPtr.Zero)!=0)throw Missing(cacheOnly);
                return Select(host,ReadRecords(result),cacheOnly);
            }
            finally{if(result!=IntPtr.Zero)DnsFree(result,1);}
        });
    }
}
