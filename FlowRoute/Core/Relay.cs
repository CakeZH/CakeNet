namespace FlowRoute;

internal sealed record Entry(string Time,string App,string Host,string Exit,string Reason,string Status,bool Ok);
internal sealed class Traffic
{
    private readonly Queue<Entry> rows=new();
    private long total,fail,open;
    internal void Open()=>Interlocked.Increment(ref open);
    internal void Close()=>Interlocked.Decrement(ref open);
    internal void Record(bool log,string? app,string host,Match? choice,string status,bool ok)
    {
        Interlocked.Increment(ref total);
        if(!ok) Interlocked.Increment(ref fail);
        if(!log) return;
        lock(rows)
        {
            if(rows.Count>=120) rows.Dequeue();
            rows.Enqueue(new(DateTime.Now.ToString("HH:mm:ss"),Path.GetFileName(app)??"未知应用",host,
                choice?.Exit??"",choice?.Reason??"",status,ok));
        }
    }
    internal void Clear(){lock(rows){rows.Clear();Interlocked.Exchange(ref total,0);Interlocked.Exchange(ref fail,0);}}
    internal Entry[] Entries(){lock(rows) return rows.Reverse().ToArray();}
    internal object Read(bool include)=>new {total=Interlocked.Read(ref total),fail=Interlocked.Read(ref fail),
        open=Interlocked.Read(ref open),entries=include?Entries():[]};
}
internal sealed record Plan(Policy Policy,Hop Provider);
internal sealed class Relay:IDisposable
{
    private readonly TcpListener listener;
    private readonly CancellationTokenSource stop=new();
    private readonly SemaphoreSlim slots=new(256);
    private volatile Plan plan;
    private readonly Traffic traffic;
    internal readonly ManualProxy Original;
    private readonly bool allowOwnProcess;
    internal int Port=>((IPEndPoint)listener.LocalEndpoint).Port;
    internal Relay(Plan plan,ManualProxy original,Traffic traffic,bool allowOwnProcess=false)
    {
        this.plan=plan;
        this.traffic=traffic;
        this.allowOwnProcess=allowOwnProcess;
        Original=original;
        listener=new TcpListener(IPAddress.Loopback,plan.Policy.Config.Port){ExclusiveAddressUse=true};
        try { listener.Start(128); }
        catch(SocketException){ throw new IOException($"无法监听 127.0.0.1:{plan.Policy.Config.Port}，请检查端口是否被占用。"); }
        _=Task.Run(()=>Accept(stop.Token));
    }
    internal void Update(Plan next)=>plan=next;
    private async Task Accept(CancellationToken token)
    {
        while(!token.IsCancellationRequested)
        {
            try
            {
                var client=await listener.AcceptTcpClientAsync(token);
                if(!slots.Wait(0)) { client.Dispose();continue; }
                _=Serve(client,token);
            }
            catch(Exception) when(token.IsCancellationRequested){return;}
            catch(SocketException){await Task.Delay(150,token);}
        }
    }
    internal static async Task<Match> Select(Policy policy,string host,string? path,CancellationToken token)
    {
        var match=policy.Decide(host,path);
        if(policy.Config.ResolveNames && policy.HasNetworks && match.Rule?.Kind!="domain" && !Targets.TryIp(host,out _))
        {
            var ips=await NameLookup.Resolve(host,0,token);
            match=policy.Decide(host,path,ips);
        }
        return match;
    }
    private async Task Serve(TcpClient client,CancellationToken token)
    {
        traffic.Open();
        using var budget=CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(22));
        var ct=budget.Token;
        bool sent=false,recorded=false;
        Match? choice=null;
        string? path=null;
        string host="";
        Plan current=plan;
        try
        {
            client.NoDelay=true;
            var input=client.GetStream();
            var head=await Head.Read(input,ct);
            var req=ProxyRequest.Parse(head);
            host=req.Host;
            current=plan;
            var policy=current.Policy;
            int pid=ProcessMap.Owner(((IPEndPoint)client.Client.RemoteEndPoint!).Port,policy.Config.Port);
            if(pid>0 && (pid==Environment.ProcessId&&!allowOwnProcess || pid==current.Provider.Owner))
                throw new IOException("检测到代理循环。");
            path=ProcessMap.PathFor(pid);
            if(host=="localhost" || host.EndsWith(".localhost") || Targets.TryIp(host,out var literal) &&
                IPAddress.IsLoopback(literal) && (req.Port==policy.Config.Port || req.Port==current.Provider.Port || !allowOwnProcess))
                throw new IOException("拒绝回环目标。");
            choice=await Select(policy,host,path,ct);
            var via=Forward.Choose(policy,choice,Original,current.Provider,host,req.Port);
            var dest=choice.Pinned?.ToString()??host;
            if(!allowOwnProcess && via.Type!="direct" && via.Port>0 && pid>0 && pid==ProcessMap.Owner(via.Port))
                throw new IOException("代理循环。");
            using var upstream=await Forward.Open(via,dest,req.Port,policy.Config.Port,ct);
            var output=upstream.GetStream();
            // A CONNECT to a pinned address keeps the origin Host field intact for plain HTTP as well.
            bool useConnect=via.Type=="http" && (req.Tunnel || choice.Pinned!=null);
            byte[] early=useConnect ? await Forward.HttpConnect(output,dest,req.Port,ct):[];
            if(req.Tunnel)
            {
                sent=true;
                await input.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(),ct);
                if(head.Rest.Length>0) await output.WriteAsync(head.Rest,ct);
                if(early.Length>0) await input.WriteAsync(early,ct);
                traffic.Record(policy.Config.Log,path,host,choice,"隧道已建立",true);recorded=true;
                budget.CancelAfter(Timeout.Infinite);
                await Bridge(input,output,client,upstream,budget);
            }
            else
            {
                await output.WriteAsync(req.Serialize(via.Type=="http"&&!useConnect),ct);
                budget.CancelAfter(TimeSpan.FromMinutes(5));
                await req.WriteBody(input,output,head.Rest,ct);
                var response=await Head.Read(output,ct);
                string? code=response.Text.Split("\r\n",2)[0].Split(' ').ElementAtOrDefault(1);
                if(!int.TryParse(code,out var status)||status<100||status>599) throw new IOException("无效的上游 HTTP 响应。");
                sent=true;
                await input.WriteAsync(Encoding.Latin1.GetBytes(response.Text+"\r\n\r\n"),ct);
                if(response.Rest.Length>0) await input.WriteAsync(response.Rest,ct);
                traffic.Record(policy.Config.Log,path,host,choice,"HTTP "+status,status<500&&status!=407);recorded=true;
                await output.CopyToAsync(input,32768,ct);
            }
        }
        catch(Exception error)
        {
            if(!recorded && !token.IsCancellationRequested && host.Length>0)
            {
                string reason=error switch
                {
                    UnauthorizedAccessException=>"规则阻止",
                    OperationCanceledException=>"连接超时",
                    SocketException se=>"连接失败 "+se.ErrorCode,
                    NotSupportedException=>"请求格式暂不支持",
                    IOException when error.GetType()==typeof(IOException) && error.InnerException==null && error.Message.Length<40=>error.Message,
                    _=>"上游或网络不可用"
                };
                traffic.Record(current.Policy.Config.Log,path,host,choice,reason,false);
            }
            if(!sent && !token.IsCancellationRequested && error is not EndOfStreamException)
            {
                string code=error switch
                {
                    InvalidDataException=>"400 Bad Request",UnauthorizedAccessException=>"403 Forbidden",
                    NotSupportedException=>"501 Not Implemented",OperationCanceledException=>"504 Gateway Timeout",_=>"502 Bad Gateway"
                };
                try
                {
                    await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {code}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"),token);
                }
                catch { }
            }
        }
        finally { client.Dispose(); traffic.Close(); slots.Release(); }
    }
    private static async Task Bridge(Stream a,Stream b,TcpClient client,TcpClient server,CancellationTokenSource budget)
    {
        async Task Copy(Stream from, Stream to,TcpClient target)
        {
            try
            {
                await from.CopyToAsync(to,32768,budget.Token);
                target.Client.Shutdown(SocketShutdown.Send);
            }
            catch { budget.Cancel(); }
        }
        var up=Copy(a,b,server); var down=Copy(b,a,client);
        await Task.WhenAny(up,down);
        budget.CancelAfter(TimeSpan.FromSeconds(12));
        await Task.WhenAll(up,down);
    }
    public void Dispose(){ stop.Cancel(); listener.Stop(); }
}
