namespace FlowRoute;

// An explicit one-host lookup for a saved SSH profile. All network input and
// parsing stay in the desktop process. The supervisor receives a bound tuple
// only. It independently checks both its startup snapshot and current routes.
internal static class SshLanDns
{
    internal static string[] Addresses(Adapter nic)=>
        nic.Online&&nic.Index>0&&nic.Kind is "wifi" or "wired"
        ?nic.Dns.Where(s=>SshRoute.IsHost(s)&&!nic.Addresses.Contains(s)).Distinct().Take(2).ToArray():[];
    internal static SshRoute[] Paths(Adapter[] adapters,RouteInfo[] routes)
    {
        var paths=new List<SshRoute>();
        foreach(var ip in adapters.SelectMany(Addresses).Distinct())
        {
            try{paths.Add(SshRoute.Resolver(ip,adapters,routes));}
            catch(InvalidOperationException){ }
        }
        return paths.Take(2).ToArray();
    }
    internal static SshRoute[] Current()
    {
        var adapters=Networks.Adapters();
        return Paths(adapters,Routes.Read(adapters)).Where(p=>Routes.IsSimpleInterface(p.Index,2)).ToArray();
    }
    internal static SshRoute Verify(SshGrant grant,NetworkView original,SshRoute[] current)
    {
        if(!grant.Lookup||!grant.Valid)throw Changed();
        var frozen=SshRoute.Resolver(grant.Target,original.Adapters,original.Routes);
        if(!grant.Matches(frozen)||!current.Contains(frozen))throw Changed();
        return frozen;
    }
    internal static SshRoute VerifiedPath(SshGrant grant,NetworkView original)=>Verify(grant,original,Current());
    private static InvalidOperationException Changed()=>new("内网或代理状态已变化。已停止查询，请重新检查网络。");
    private static async Task<string> Ask(string host,Tunnel? session,SshRoute path,Func<bool> authorized)
    {
        void Check()
        {
            if(session!=null&&(!session.Alive||session.Held)||!Current().Contains(path)||!authorized())throw Changed();
        }
        Check();
        using var client=SshRoute.BindSocket(IPAddress.Parse(path.Source),path.Index);
        int port=((IPEndPoint)client.LocalEndPoint!).Port;
        var request=new SshGrant(path.Target,path.Source,path.Index,[port],Lookup:true);
        if(session!=null&&!await session.LookupSocket(request).ConfigureAwait(false))throw Changed();
        try
        {
            Check();
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var endpoint=new IPEndPoint(IPAddress.Parse(path.Target),53);
            await client.ConnectAsync(endpoint,timeout.Token).ConfigureAwait(false);
            if(!SshRoute.Pinned(client,path.Index)||!endpoint.Equals(client.RemoteEndPoint)||
               client.LocalEndPoint is not IPEndPoint local||local.Address.ToString()!=path.Source||local.Port!=port)throw Changed();
            Check();
            using var stream=new NetworkStream(client,ownsSocket:false);
            var result=await SshDnsWire.Exchange(stream,host,timeout.Token).ConfigureAwait(false);
            Check();
            // Do not let even a syntactically private response select the
            // local machine, the gateway, DNS, another VPN, or a different NIC.
            var target=SshRoute.Capture(result);
            if(target.Index!=path.Index||target.Nic!=path.Nic||target.Source!=path.Source||
               target.DefaultGateway!=path.DefaultGateway)throw Changed();
            return result;
        }
        finally
        {
            // Hold exclusive ownership of the source port through revocation.
            // No renewal is accepted even if the desktop becomes unresponsive.
            if(session!=null&&!await session.LookupSocket(null).ConfigureAwait(false))throw Changed();
        }
    }
    internal static async Task<string> ResolveSite(string name,Tunnel? session,SshRoute[] paths,Func<bool> authorized)
    {
        string host=SshProfile.CheckHost(name);
        if(SshRoute.IsHost(host)||paths.Length is <1 or >2||!paths.SequenceEqual(Current()))throw Changed();
        foreach(var path in paths)
        {
            try{return await Ask(host,session,path,authorized).ConfigureAwait(false);}
            catch(InvalidDataException){throw;}
            catch(Exception e)when(e is IOException or OperationCanceledException or SocketException){}
        }
        throw new InvalidOperationException("内网 DNS 没有响应。可以填写管理员确认的内网地址。");
    }
    internal static async Task<string> Resolve(SshProfile profile,Tunnel session,SshRoute[] consent)
    {
        if(SshRoute.IsHost(profile.Checked().Host)||consent.Length is <1 or >2||
           !consent.SequenceEqual(Current()))throw Changed();
        foreach(var path in consent)
        {
            try{return await Ask(profile.Host,session,path,()=>SshProfiles.Get(profile.Key)==profile).ConfigureAwait(false);}
            // Fail over only on transport failure, to the other confirmed
            // private resolver. Never retry an ambiguous or negative answer.
            catch(InvalidDataException){throw;}
            catch(Exception e)when(e is IOException or OperationCanceledException or SocketException){ }
        }
        throw new InvalidOperationException("内网 DNS 未响应。请确认已连接可信内网，并且支持 TCP 查询。代理仍在运行。");
    }
}
