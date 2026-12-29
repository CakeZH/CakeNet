namespace FlowRoute;

internal sealed record Hop(string Type,int Port=0,string? Nic=null,int Owner=0,bool InterfaceDns=false);
internal static class Forward
{
    internal static Hop Choose(Policy policy,Match match,ManualProxy system,Hop provider,string host,int port)
    {
        var id=match.Exit;
        if(id=="block") throw new UnauthorizedAccessException("已按规则阻止。");
        if(id=="route") return new("direct");
        if(id.StartsWith("nic:")) return new("direct",Nic:id,InterfaceDns:policy.Config.InterfaceDns);
        if(id=="v2ray") return provider;
        if(id=="system")
        {
            if(system.Auto) throw new IOException("不支持自动代理，请另选默认出口。");
            if(!system.Enabled || system.Skips(host,port)) return new("direct");
            if(system.LocalPort==0) throw new IOException("原代理并非单一本地 HTTP 代理。");
            return new("http",system.LocalPort);
        }
        var proxy=policy.Config.Proxies.FirstOrDefault(x=>"local:"+x.Id==id)??throw new IOException("代理已删除。");
        return new(proxy.Protocol,proxy.Port);
    }
    internal static async Task<TcpClient> Open(Hop hop,string host,int port,int listenPort,CancellationToken token)
    {
        if(hop.Type=="unavailable") throw new IOException("代理内核未就绪。");
        if(hop.Type!="direct")
        {
            if(hop.Port==listenPort) throw new IOException("代理端口循环。");
            if(hop.Owner>0 && ProcessMap.Owner(hop.Port)!=hop.Owner) throw new IOException("上游代理已更换或停止。");
            var upstream=new TcpClient(AddressFamily.InterNetwork){NoDelay=true};
            try
            {
                await upstream.ConnectAsync(IPAddress.Loopback,hop.Port,token);
                if(hop.Type=="socks5") await Socks(upstream.GetStream(),host,port,token);
                return upstream;
            }
            catch { upstream.Dispose();throw; }
        }
        int index=0;
        if(hop.Nic!=null)
        {
            var nic=Networks.Get(hop.Nic)??throw new IOException("指定网卡离线。");
            var properties=nic.GetIPProperties();
            index=nic.Supports(NetworkInterfaceComponent.IPv4)?properties.GetIPv4Properties().Index:properties.GetIPv6Properties().Index;
        }
        var ips=await NameLookup.Resolve(host,hop.Nic!=null && hop.InterfaceDns?index:0,token);
        var server=await ConnectDirect(ips,port,index,listenPort,token);
        return server;
    }
    internal static async Task<TcpClient> ConnectDirect(IPAddress[] ips,int port,int index,int listenPort,CancellationToken token)
    {
        Exception? last=null;
        foreach(var ip in ips.Distinct().Take(8))
        {
            if(ip.Equals(IPAddress.Any)||ip.Equals(IPAddress.IPv6Any)||ip.Equals(IPAddress.Broadcast)||
                ip.IsIPv6Multicast||IPAddress.IsLoopback(ip) && port==listenPort) throw new IOException("目标不可用。");
            var client=new TcpClient(ip.AddressFamily){NoDelay=true};
            try
            {
                if(index>0)
                {
                    bool v4=ip.AddressFamily==AddressFamily.InterNetwork;
                    // IP_UNICAST_IF takes an index in network byte order. IPV6_UNICAST_IF takes host order.
                    client.Client.SetSocketOption(v4?SocketOptionLevel.IP:SocketOptionLevel.IPv6,(SocketOptionName)31,
                        v4?IPAddress.HostToNetworkOrder(index):index);
                }
                using var budget=CancellationTokenSource.CreateLinkedTokenSource(token);
                if(ips.Length>1) budget.CancelAfter(TimeSpan.FromSeconds(4));
                await client.ConnectAsync(ip,port,budget.Token);
                return client;
            }
            catch(Exception e)
            {
                last=e; client.Dispose(); token.ThrowIfCancellationRequested();
            }
        }
        throw last??new IOException("域名没有可用地址。");
    }
    internal static string Authority(string host,int port) => host.Contains(':') ? $"[{host}]:{port}" : $"{host}:{port}";
    internal static async Task<byte[]> HttpConnect(Stream stream,string host,int port,CancellationToken token)
    {
        string dest=Authority(host,port);
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\n"),token);
        var reply=await Head.Read(stream,token);
        var line=reply.Text.Split("\r\n",2)[0].Split(' ');
        if(line.Length<2 || !line[0].StartsWith("HTTP/1.") || line[1]!="200")
            throw new IOException("上游拒绝连接。");
        return reply.Rest;
    }
    internal static async Task Socks(Stream stream,string host,int port,CancellationToken token)
    {
        byte[] pair=new byte[2];
        await stream.WriteAsync(new byte[]{5,1,0},token);
        await stream.ReadExactlyAsync(pair,token);
        if(pair[0]!=5||pair[1]!=0) throw new IOException("SOCKS5 代理需要认证或协议不匹配。");
        var data=new List<byte>{5,1,0};
        if(Targets.TryIp(host,out var ip))
        {
            data.Add(ip.AddressFamily==AddressFamily.InterNetwork?(byte)1:(byte)4);
            data.AddRange(ip.GetAddressBytes());
        }
        else
        {
            var name=Encoding.ASCII.GetBytes(host);
            if(name.Length>255) throw new InvalidDataException("域名过长。");
            data.Add(3); data.Add((byte)name.Length); data.AddRange(name);
        }
        data.Add((byte)(port>>8)); data.Add((byte)port);
        await stream.WriteAsync(data.ToArray(),token);
        var result=new byte[4];
        await stream.ReadExactlyAsync(result,token);
        if(result[0]!=5||result[1]!=0) throw new IOException("SOCKS5 上游无法连接目标。");
        int len=result[3] switch{ 1=>4,4=>16,3=>0,_=>throw new IOException("SOCKS5 应答无效。")};
        if(len==0) { await stream.ReadExactlyAsync(pair.AsMemory(0,1),token); len=pair[0]; }
        await stream.ReadExactlyAsync(new byte[len+2],token);
    }
}
