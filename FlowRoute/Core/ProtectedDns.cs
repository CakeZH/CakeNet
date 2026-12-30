using System.Net.Http;
using System.Security.Cryptography;
using System.Buffers.Binary;

namespace FlowRoute;

internal static class ProtectedDns
{
    internal const string ProbeHost="example.com", WarmHost="example.net";
    internal static bool Allowed(string value)
    {
        if(!Targets.TryIp(value,out var ip)||ip.AddressFamily!=AddressFamily.InterNetwork||ip.ToString()!=value)return false;
        var b=ip.GetAddressBytes();
        return b[0] is not (0 or 10 or 127 or >=224)
            &&!(b[0]==169&&b[1]==254)&&!(b[0]==172&&b[1] is >=16 and <=31)
            &&!(b[0]==192&&b[1]==168)&&!(b[0]==100&&b[1] is >=64 and <128)
            &&!(b[0]==198&&b[1] is 18 or 19);
    }

    internal static async Task<string> Pin(string host)
    {
        if(Targets.TryIp(host,out var address))
        {
            if(!Allowed(address.ToString()))throw new InvalidDataException("首跳需要公网 IPv4 节点，请在节点页换一个。");
            return address.ToString();
        }
        // Resolve ONLY the initial dialer's hostname before the tunnel exists.
        // A literal socket destination avoids asking the system to resolve the DoH service.
        using var handler=new SocketsHttpHandler{
            UseProxy=false,UseCookies=false,AllowAutoRedirect=false,ConnectTimeout=TimeSpan.FromSeconds(5),
            ConnectCallback=async(context,cancel)=>{
                if(context.DnsEndPoint.Host!="cloudflare-dns.com"||context.DnsEndPoint.Port!=443)
                    throw new InvalidOperationException();
                var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
                try{
                    await socket.ConnectAsync(new IPEndPoint(IPAddress.Parse(TunnelPlan.Resolver),443),cancel);
                    return new NetworkStream(socket,true);
                }catch{socket.Dispose();throw;}
            }
        };
        using var http=new HttpClient(handler){MaxResponseContentBufferSize=65536,Timeout=TimeSpan.FromSeconds(8)};
        return await Lookup(http,host);
    }
    internal static async Task<string> Lookup(HttpClient http,string host)
    {
        try
        {
            string name=Targets.Domain(host);
            using var request=new HttpRequestMessage(HttpMethod.Get,"https://cloudflare-dns.com/dns-query?type=A&name="+Uri.EscapeDataString(name));
            request.Headers.Accept.ParseAdd("application/dns-json");
            using var response=await http.SendAsync(request);
            response.EnsureSuccessStatusCode();
            using var data=JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
            var root=data.RootElement;
            if(root.GetProperty("Status").GetInt32()!=0)throw new InvalidDataException();
            foreach(var answer in root.GetProperty("Answer").EnumerateArray())
                if(answer.GetProperty("type").GetInt32()==1&&answer.GetProperty("data").GetString() is string text&&Allowed(text))return text;
        }
        catch{}
        throw new InvalidDataException("无法加密解析所选节点。请更换节点或检查网络，未改用本地解析。");
    }

    // A non-identifying DNS query exercises the TUN, proxy and remote DoH path together.
    // UDP/53 to the physical network is already denied by the transport guard.
    internal static byte[] Query(bool warm=false)
    {
        // Both fixed, non-user names have the same two-label wire format.
        var labels=(warm?WarmHost:ProbeHost).Split('.');
        byte[] bytes=[0,0,1,0,0,1,0,0,0,0,0,0,
            ..labels.SelectMany(s=>new byte[]{(byte)s.Length}.Concat(Encoding.ASCII.GetBytes(s))),0,0,1,0,1];
        RandomNumberGenerator.Fill(bytes.AsSpan(0,2));return bytes;
    }
    internal static bool Answer(ReadOnlySpan<byte> q,ReadOnlySpan<byte> response)
    {
        if(q.Length!=29||response.Length<q.Length+16||!q[..2].SequenceEqual(response[..2])||
            (response[2]&0xFA)!=0x80||(response[3]&15)!=0||BinaryPrimitives.ReadUInt16BigEndian(response[4..])!=1||
            BinaryPrimitives.ReadUInt16BigEndian(response[6..])==0||!response.Slice(12,q.Length-12).SequenceEqual(q[12..]))
            return false;
        // Xray constructs a DNS IN/A answer for the question, either compressed or verbatim.
        int at=q.Length;
        if(response[at]==0xc0&&response[at+1]==12)at+=2;
        else if(response[at..].StartsWith(q[12..^4]))at+=q.Length-16;
        else return false;
        if(response.Length<at+14||BinaryPrimitives.ReadUInt32BigEndian(response[at..])!=0x00010001||
            BinaryPrimitives.ReadUInt16BigEndian(response[(at+8)..])!=4)return false;
        return Allowed(new IPAddress(response.Slice(at+10,4)).ToString());
    }
    // The two DNS clients have separate HTTPS pools. Bring up the ordinary
    // one alongside the mandatory cold probe. It never decides readiness,
    // delays startup for a second round trip, or runs on periodic checks.
    internal static async Task<bool> InitialCheck(int tunIndex,bool warm,CancellationToken ct)
    {
        if(!warm)return await Check(tunIndex,ct);
        using var stop=CancellationTokenSource.CreateLinkedTokenSource(ct);
        var priming=Exchange(tunIndex,true,stop.Token);
        try{return await Check(tunIndex,ct);}
        finally{stop.Cancel();await priming;}
    }
    private static async Task<bool> Exchange(int tunIndex,bool warm,CancellationToken ct)
    {
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(4));
        try
        {
            if(!TunnelPlan.IsDefault(tunIndex))return false;
            using var client=new UdpClient(AddressFamily.InterNetwork);
            client.Connect(IPAddress.Parse(TunnelPlan.Resolver),53);
            byte[] request=Query(warm);
            await client.SendAsync(request.AsMemory(),limit.Token);
            var received=await client.ReceiveAsync(limit.Token);
            return Answer(request,received.Buffer);
        }
        catch when(warm||!ct.IsCancellationRequested){return false;}
    }
    internal static async Task<bool> Check(int tunIndex,CancellationToken ct)
    {
        for(int i=0;i<2;i++)
        {
            ct.ThrowIfCancellationRequested();
            if(await Exchange(tunIndex,false,ct))return true;
        }
        return false;
    }
}
