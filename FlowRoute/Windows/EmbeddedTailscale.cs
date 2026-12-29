namespace FlowRoute;

internal sealed record ReceivedFile(string Name,long Size)
{
    public string DisplaySize=>Size>=1048576?$"{Size/1048576d:N1} MB  ·  {Size:N0} 字节":$"{Size:N0} 字节";
}
internal sealed partial class EmbeddedTailscale : IMeshClient, IDisposable
{
    private volatile LinkProcess? worker;
    internal void Interrupt(){RevokeSsh("protection");worker?.Abort();}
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
    internal static bool IsSignIn(string url)=>Regex.IsMatch(url,@"\Ahttps://login\.tailscale\.com/a/[A-Za-z0-9_-]{1,160}/?\z",RegexOptions.CultureInvariant);
    public async Task<MeshSnapshot> Read()
    {
        if(!IsOpen){RevokeSsh();return last=MeshSnapshot.Unavailable("stopped");}
        try{return last=CheckSsh(await Run(w=>w.Status()));}
        catch{RevokeSsh();return last=MeshSnapshot.Unavailable("unavailable");}
    }
    public async Task Toggle(bool connect)
    {
        if(!connect){await Close();return;}
        try
        {
            await Run(w=>w.Call(new{op="start"}),30,start:true);
        }
        catch
        {
            await Close();
            throw new InvalidOperationException("内置 Tailscale 启动失败。请检查组件和当前账户的设备数据。");
        }
    }
    internal async Task Close()
    {
        var closed=ssh;
        closed?.Cancel();
        if(closed!=null)await closed.Completion.ConfigureAwait(false);
        ssh=null;
        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            var w=worker;worker=null;
            last=MeshSnapshot.Unavailable("stopped");
            if(w!=null)await Task.Run(w.Dispose).ConfigureAwait(false);
        }
        finally{gate.Release();}
    }
    internal async Task<bool> RefreshRoute()
    {
        if(!IsOpen)return true;
        try
        {
            await Run(w=>w.Call(new{op="routeRefresh"}));
            return true;
        }
        catch{return false;}
    }
    internal async Task<string> SignIn()
    {
        string link=await Run(w=>w.Call(new{op="auth"}).GetProperty("url").GetString()??"");
        if(!IsSignIn(link))throw new InvalidOperationException("未获得有效的 Tailscale 官方登录地址，请刷新。");
        return link;
    }
    private record Operation(string Op,string Self,long Owner,string Peer="",string Address="",string Name="",long Size=0,bool Enable=false);
    private Operation Request(string op,string ip="",string file="",long size=0,bool enable=false)
    {
        if(!last.Connected||last.Self==null)throw NotReady();
        var peer=ip==""?null:last.Peers.SingleOrDefault(p=>p.Address==ip&&p.Online);
        if(ip!=""&&(peer==null||!MeshSnapshot.IsAddress(ip)))throw NotReady();
        if(op=="send"&&peer?.CanSend!=true)throw NotReady();
        if(file!=""&&!MeshFiles.SafeName(file))throw new InvalidDataException("文件名不可用。");
        return new(op,last.Self.DeviceId,last.User,peer?.DeviceId??"",ip,file,size,enable);
    }
    public async Task<MeshPing> Ping(string ip)
    {
        var q=Request("ping",ip);
        var result=await Run(w=>w.Call(q));
        var kind=result.GetProperty("kind").GetString();
        if(kind is "direct" or "relay" or "reachable" &&result.TryGetProperty("ms",out var time))
            return new(kind,Math.Clamp(time.GetInt32(),1,99999));
        return new("timeout",null);
    }
    public async Task Send(string ip,string name,Stream source,IProgress<long> progress,CancellationToken token)
    {
        var q=Request("send",ip,name,source.Length);
        if(source.Position!=0)throw NotReady();
        await Run(w=>{w.Upload(q,source,progress,token);return true;},43200,token);
    }
    internal async Task Receive(bool enable)
    {
        var q=Request("receive",enable:enable);
        await Run(w=>w.Call(q));
    }
    internal async Task Logout()
    {
        var q=Request("logout");
        RevokeSsh();
        await Run(w=>w.Call(q));
        await Close();
    }
    internal async Task<ReceivedFile[]> Inbox()
    {
        var q=Request("list");
        var result=await Run(w=>w.Call(q).GetProperty("files").Deserialize<ReceivedFile[]>(Data.Json));
        return (result??[]).Where(f=>f.Size>=0&&MeshFiles.SafeName(f.Name)).ToArray();
    }
    internal async Task Remove(ReceivedFile f)
    {
        var q=Request("remove",file:f.Name,size:f.Size);
        await Run(w=>w.Call(q));
    }
    internal async Task Fetch(ReceivedFile f,Stream file)
    {
        var q=Request("fetch",file:f.Name,size:f.Size);
        await Run(w=>{w.Download(q,file,f.Size,CancellationToken.None);return true;},3600);
    }
    internal static ProcessStartInfo RemoteCommand(int port)
    {
        if(port is <1024 or >65535)throw new InvalidDataException("远程桌面临时端口无效。");
        var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"mstsc.exe")){
            UseShellExecute=false,WorkingDirectory=Environment.SystemDirectory};
        info.ArgumentList.Add("/v:127.0.0.1:"+port.ToString(CultureInfo.InvariantCulture));
        info.ArgumentList.Add("/prompt");info.ArgumentList.Add("/public");
        return info;
    }
    internal async Task RemoteDesktop(MeshPeer target)
    {
        if(target.Platform!="Windows"||!target.Online)throw NotReady();
        var q=Request("desktop",target.Address);
        int port=await Run(w=>w.Call(q).GetProperty("port").GetInt32());
        try
        {
            using var terminal=Process.Start(RemoteCommand(port))??throw NotReady();
            int source=await Run(w=>w.Call(q with{Op="accept"}).GetProperty("source").GetInt32(),22);
            if(terminal.HasExited||source is <1 or >65535||ProcessMap.Owner(source,port)!=terminal.Id)throw NotReady();
            await Run(w=>w.Call(q with{Op="allow"}));
        }
        catch
        {
            if(IsOpen)try{await Run(w=>w.Call(new{op="cancelDesktop"}));}catch{}
            throw new InvalidOperationException("未能建立到这台电脑的远程桌面连接。请检查对方的服务及访问权限。");
        }
    }
    public void Dispose()
    {
        RevokeSsh();
        worker?.Dispose();worker=null;
    }
}
