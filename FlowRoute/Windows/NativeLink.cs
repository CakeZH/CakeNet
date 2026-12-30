namespace FlowRoute;

internal sealed partial class NativeLink : IMeshClient, IDisposable
{
    private volatile LinkProcess? worker;
    internal void Interrupt(){RevokeMac();RevokeSsh("protection");CancelDirect();worker?.Abort();}
    private MeshSnapshot last=MeshSnapshot.Unavailable("stopped");
    private readonly SemaphoreSlim gate=new(1,1);
    internal bool IsOpen=>worker is {Alive:true};
    private static InvalidOperationException NotReady()=>new("内置互联暂时不可用，请刷新或重新连接。");

    private async Task<T> Run<T>(Func<LinkProcess,T> operation,int seconds=14,CancellationToken token=default,bool start=false)
    {
        await gate.WaitAsync(token).ConfigureAwait(false);
        try{
            return await Task.Run(()=>{
                token.ThrowIfCancellationRequested();
                if(start)
                {
                    if(IsOpen)throw NotReady();
                    worker?.Dispose();worker=null;
                    worker=new LinkProcess();
                }
                var link=worker??throw NotReady();
                using var limit=CancellationTokenSource.CreateLinkedTokenSource(token);
                limit.CancelAfter(TimeSpan.FromSeconds(seconds));
                using var end=limit.Token.Register(link.Abort);
                try{return operation(link);}
                catch(LinkRefusal){throw NotReady();}
                catch
                {
                    link.Abort();
                    token.ThrowIfCancellationRequested();
                    throw NotReady();
                }
            }).ConfigureAwait(false);
        }
        finally{gate.Release();}
    }
    internal readonly DirectTable Direct=new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string,DirectBroker> sites=new();
    private volatile DirectBroker? privatePair;
    internal bool Connected=>IsOpen&&last.Connected;
    internal bool Connecting=>IsOpen&&last.Connecting;
    internal bool SharingSites=>!sites.IsEmpty;
    private void CancelDirect()
    {
        libraryOffer?.Cancel();
        privatePair?.Cancel();
        foreach(var item in sites.Values)item.Cancel();
    }
    internal async Task Close()
    {
        CancelDirect();
        RevokeMac();RevokeSsh();
        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            var w=worker;worker=null;
            last=MeshSnapshot.Unavailable("stopped");
            if(w!=null)await Task.Run(w.Dispose).ConfigureAwait(false);
            foreach(var pair in sites.Values)await pair.Completion.ConfigureAwait(false);
            if(privatePair!=null)await privatePair.Completion.ConfigureAwait(false);
            if(ssh!=null)await ssh.Completion.ConfigureAwait(false);
            if(mac!=null)await mac.Completion.ConfigureAwait(false);
            if(libraryOffer!=null){libraryOffer.Cancel();await libraryOffer.Completion.ConfigureAwait(false);libraryOffer=null;}
            sites.Clear();privatePair=null;mac=null;ssh=null;
        }
        finally{gate.Release();}
    }
    public async Task<MeshSnapshot> Read()
    {
        if(!IsOpen){CancelDirect();RevokeSsh();return last=MeshSnapshot.Unavailable("stopped");}
        try
        {
            var current=CheckSsh(await Run(w=>w.Status()));
            foreach(var site in sites.ToArray())
                if(!site.Value.Active||!current.LocalSites.Any(x=>x.Id==site.Key))
                    if(sites.TryRemove(site.Key,out var old))old.Cancel();
            if(privatePair is {Active:false}&&current.Connecting&&(current.Relay=="off"||!Direct.Available))
            {
                await Close();
                throw NotReady();
            }
            return last=current;
        }
        catch{Interrupt();return last=MeshSnapshot.Unavailable("unavailable");}
    }
    internal async Task Start()
    {
        try
        {
            if(IsOpen)throw NotReady();
            await Close();
            await Run(w=>w.Call(new{op="start"}),20,start:true);
            if((await Read()).Self==null)throw NotReady();
        }
        catch{await Close();throw new InvalidOperationException("无法打开设备身份，请检查互联组件和当前 Windows 账户。");}
    }
    internal async Task<string> Card()
    {
        var code=await Run(w=>w.Call(new{op="card"}).GetProperty("code").GetString()??"");
        if(!Regex.IsMatch(code,@"\ACN1\.[A-Za-z0-9_-]{100,1500}\z"))throw NotReady();
        return code;
    }
    internal async Task<bool> Pair(string code,string address,Func<string,string,bool> confirm)
    {
        if(code.Length>1550||address.Length>15||last.State!="pair")throw NotReady();
        JsonElement info;
        try{info=await Run(w=>w.Call(new{op="inspect",code,address}));}
        catch{throw new InvalidDataException("请检查 Mac 配对码和直连地址。请从 Mac 的 CakeNet 重新复制配对码。");}
        string peer=info.GetProperty("peer").GetString()??"",self=info.GetProperty("self").GetString()??"";
        address=info.GetProperty("address").GetString()??"";
        if(!DirectAddress.Valid(address)||self!=last.Self?.DeviceId||!MeshSnapshot.IsIdentity(peer)||peer==self)throw NotReady();
        if(!confirm(MeshSnapshot.Finger(peer),address))return false;
        await Run(w=>w.Call(new{op="pair",code,address,peer,self}));
        return (await Read()).Peers.Length==1;
    }
    internal async Task Connect(bool selective)
    {
        var current=await Read();
        if(current.Peers is not [var mac]||current.Self==null||current.Connecting||!Direct.Available)throw NotReady();
        SshRoute? path=null;
        if(SshRoute.IsHost(current.Endpoint))
        {
            try{path=SshRoute.Capture(current.Endpoint);}
            catch(InvalidOperationException) when(current.Relay!="off"&&Direct.Available){/* No private route. No broker permission. */}
        }
        try
        {
            await Run(w=>{
                var broker=path==null?null:new DirectBroker(w.Id,path,DirectSocket.DevicePort,Direct);
                privatePair=broker;
                return w.Call(new{op="connect",policy=selective?"selective":"local",peer=mac.DeviceId,self=current.Self.DeviceId,broker=broker?.Ticket??""});
            });
            await Read();
        }
        catch{privatePair?.Cancel();throw new InvalidOperationException("无法连接这台 Mac。请检查配对地址和本机网络。");}
    }
    internal async Task Unpair()
    {
        var current=await Read();
        if(current.Peers is not [var peer]||current.Self==null)throw NotReady();
        CancelDirect();RevokeMac();RevokeSsh();
        await Run(w=>w.Call(new{op="forget",peer=peer.DeviceId,self=current.Self.DeviceId}));
        await Close();
    }
    internal async Task SetRelay(string code,bool enable)
    {
        var current=await Read();
        if(current.Connecting||current.Peers is not [var peer]||current.Self==null)throw NotReady();
        await Run(w=>w.Call(new{op="relay",code,enable,peer=peer.DeviceId,self=current.Self.DeviceId}));
    }
    internal async Task ChangeAddress(string value)
    {
        if(!DirectAddress.Valid(value))throw new InvalidDataException("请填写可直达的 Mac IPv4 地址。");
        var current=await Read();
        if(current.Connecting||current.Peers is not [var peer]||current.Self==null)throw NotReady();
        await Run(w=>w.Call(new{op="address",address=value,peer=peer.DeviceId,self=current.Self.DeviceId}));
    }
    private sealed record Operation(string Op,string Self,string Peer,string Address,bool Enable);
    private Operation Request(string op,string id,bool enable=false)
    {
        if(!last.Connected||last.Self==null||last.Peers is not [var peer]||id!=peer.Address&&id!=peer.DeviceId)throw NotReady();
        return new(op,last.Self.DeviceId,peer.DeviceId,peer.Address,enable);
    }
    public async Task<MeshPing> Ping(string key)
    {
        var q=Request("ping",key);
        var response=await Run(w=>w.Call(q));
        string kind=response.GetProperty("kind").GetString()??"";
        if(kind is not ("direct" or "zrok"))throw NotReady();
        return new(kind,Math.Clamp(response.GetProperty("ms").GetInt32(),1,99999));
    }
    internal async Task ShareWeb(MeshPeer peer,IntranetSite site,SshRoute path)
    {
        if(!site.Permits(path.Target)||!path.Current()||sites.Count>=8||last.LocalSites.Any(s=>s.Origin==site.Origin))
            throw new InvalidOperationException("请检查地址和共享列表，每次最多共享 8 个不同网站。");
        var q=Request("webStart",peer.DeviceId,true);
        await Run(w=>{
            var holder=new DirectBroker(w.Id,path,site.Port,Direct);
            try
            {
                var r=w.Call(new{q.Op,q.Self,q.Peer,q.Enable,origin=site.Origin,target=path.Target,broker=holder.Ticket});
                string id=r.GetProperty("id").GetString()??"";
                if(!holder.Active||!sites.TryAdd(id,holder))throw NotReady();
                return true;
            }
            catch{holder.Cancel();throw;}
        });
    }
    internal async Task StopWeb(string id)
    {
        if(sites.TryRemove(id,out var holder))
        {
            holder.Cancel();
            await holder.Completion;
        }
        if(IsOpen)await Run(w=>w.Call(new{op="webStop",id}));
    }
    internal async Task<(IntranetSite Site,int Port)> OpenWeb(MeshPeer peer,WebGrant selected)
    {
        if(!last.RemoteSites.Contains(selected))throw NotReady();
        var q=Request("webOpen",peer.DeviceId);
        var r=await Run(w=>w.Call(new{q.Op,q.Peer,q.Self,id=selected.Id}));
        if(r.GetProperty("origin").GetString()!=selected.Origin||
            !IPEndPoint.TryParse(r.GetProperty("local").GetString()??"",out var local)||!local.Address.Equals(IPAddress.Loopback)||local.Port<1024)
            throw NotReady();
        return (IntranetSite.Parse(selected.Origin),local.Port);
    }
    internal async Task BindWeb(MeshPeer peer,string id,int pid,long birth)
    {
        var q=Request("webBind",peer.DeviceId);
        await Run(w=>w.Call(new{q.Op,q.Peer,q.Self,id,pid,birth}));
    }
    internal async Task CloseWeb(string id)
    {
        if(IsOpen)await Run(w=>w.Call(new{op="webClose",id}));
    }
    public void Dispose()
    {
        CancelDirect();RevokeMac();RevokeSsh();Direct.Dispose();
        worker?.Dispose();worker=null;
    }
}
