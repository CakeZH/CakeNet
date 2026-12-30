using System.IO.Pipes;
using Microsoft.Win32.SafeHandles;

namespace FlowRoute;

// The only listener in Windows is a current-user, short-lived named pipe.
// The desktop and its verified child check each other's PID at both ends.
internal sealed class SshPipes
{
    [DllImport("kernel32.dll")]private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out int pid);
    private readonly int linkPid;
    private readonly Func<Stream,CancellationToken,Task> handle;
    private readonly CancellationTokenSource stop;
    private readonly CancellationToken token;
    private int owner;
    internal string Ticket {get;}=Data.Id();
    internal Task Completion {get;}
    internal SshPipes(int pid,CancellationTokenSource lifetime,Func<Stream,CancellationToken,Task> handler)
    {
        if(pid<=0)throw new InvalidOperationException();
        linkPid=pid;handle=handler;stop=lifetime;token=stop.Token;
        Completion=Serve();
    }
    private NamedPipeServerStream Create()=>new("CakeNet-Ssh-"+Ticket,PipeDirection.InOut,12,PipeTransmissionMode.Byte,
        PipeOptions.CurrentUserOnly|PipeOptions.Asynchronous);
    private async Task Serve()
    {
        List<Task> active=[];
        try
        {
            while(!token.IsCancellationRequested)
            {
                NamedPipeServerStream? wait=Create();
                try
                {
                    await wait.WaitForConnectionAsync(token).ConfigureAwait(false);
                    active.RemoveAll(t=>t.IsCompleted);
                    if(active.Count>=SshRoute.MaxConnections+2||
                        !GetNamedPipeClientProcessId(wait.SafePipeHandle,out int actual)||actual!=linkPid)continue;
                    active.Add(Dispatch(wait));
                    wait=null;
                }
                finally{wait?.Dispose();}
            }
        }
        catch(Exception e) when(e is IOException or UnauthorizedAccessException or OperationCanceledException or InvalidOperationException){}
        finally
        {
            stop.Cancel();
            await Task.WhenAll(active).ConfigureAwait(false);
        }
    }
    private async Task Dispatch(NamedPipeServerStream pipe)
    {
        bool lease=false;
        using(pipe)
        using(token.Register(pipe.Dispose))
        try
        {
            byte[] code=new byte[1];
            using(var limit=CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                limit.CancelAfter(3500);
                await pipe.ReadExactlyAsync(code,limit.Token).ConfigureAwait(false);
                if(code[0]==1)lease=Interlocked.CompareExchange(ref owner,1,0)==0;
                if(!lease&&(code[0]!=2||Volatile.Read(ref owner)!=1))return;
                await pipe.WriteAsync(code,limit.Token).ConfigureAwait(false);
            }
            if(lease)await pipe.ReadAsync(code.AsMemory(),token).ConfigureAwait(false);
            else await handle(pipe,token).ConfigureAwait(false);
        }
        catch(Exception e) when(e is IOException or SocketException or OperationCanceledException or InvalidOperationException){}
        finally{if(lease)stop.Cancel();}
    }
}

internal sealed class SshBroker
{
    private readonly CancellationTokenSource lifetime=new(TimeSpan.FromHours(8));
    private readonly SemaphoreSlim sync=new(1,1);
    private readonly SshPipes ipc;
    private readonly HashSet<int> ports=[];
    private readonly SshRoute path;
    private volatile bool switching;
    private volatile Tunnel? tunnel;
    private volatile string issue="";
    internal string Ticket=>ipc.Ticket;
    internal bool Active=>!lifetime.IsCancellationRequested&&Minutes>0;
    internal string Issue=>issue==""&&Minutes==0?"expired":issue;
    internal string Target=>path.Target;
    private readonly long started=Environment.TickCount64;
    private readonly long startedUtc=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    // Relative timers may pause during sleep. A clock rollback must not
    // extend the monotonic deadline either. Use the earlier expiration.
    internal static int Remaining(long elapsed,long utcElapsed)
    {
        long ms=8*60*60*1000-Math.Max(0,Math.Max(elapsed,utcElapsed));
        return ms<=0?0:(int)((ms+59999)/60000);
    }
    internal int Minutes=>Remaining(Environment.TickCount64-started,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()-startedUtc);
    internal SshProfile? Profile {get;}
    internal string Login {get;}
    internal bool Alias {get;}
    internal string Device {get;}
    internal Task Completion=>ipc.Completion;
    internal SshBroker(int pid,SshRoute route,string login,bool alias,string peer,Tunnel? protectedSession,SshProfile? profile)
    {
        path=route;Login=login;Alias=alias;Device=peer;tunnel=protectedSession;Profile=profile;
        ipc=new(pid,lifetime,Forward);
        _=Monitor();
    }
    internal void Cancel(string why="")
    {
        if(lifetime.IsCancellationRequested)return;
        if(why!="")issue=why;
        lifetime.Cancel();
    }
    private async Task Monitor()
    {
        var ct=lifetime.Token;
        try
        {
            using var timer=new PeriodicTimer(TimeSpan.FromSeconds(1.5));
            long nextRenewal=0;
            while(await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                if(!Active){Cancel("expired");return;}
                if(!path.Current()){Cancel("route");return;}
                if(switching||tunnel is not { } t)continue;
                if(!t.Alive||t.Held){Cancel("protection");return;}
                if(Environment.TickCount64<nextRenewal)continue;
                await sync.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    if(!switching&&t==tunnel&&Active&&ports.Count>0&&
                        !await t.RenewSsh().ConfigureAwait(false)&&!switching&&t==tunnel)
                    {Cancel("protection");return;}
                    nextRenewal=Environment.TickCount64+Tunnel.LeaseMs/3;
                }
                finally{sync.Release();}
            }
        }
        catch(OperationCanceledException){}
        catch{Cancel("route");}
    }
    internal void Switching()=>switching=true;
    // Explicit proxy switch-off keeps the authorized LAN socket pinned.
    internal void Direct(){tunnel=null;switching=false;}
    internal async Task Attach(Tunnel session)
    {
        await sync.WaitAsync().ConfigureAwait(false);
        try
        {
            if(!Active)return;
            tunnel=session;
            if(!path.Current()||ports.Count>0&&!await Refresh().ConfigureAwait(false))Cancel("protection");
        }
        finally{switching=false;sync.Release();}
    }
    private async Task<bool> Refresh()
    {
        var current=tunnel;
        if(current==null)return true;
        var grant=!Active||ports.Count==0?null:new SshGrant(path.Target,path.Source,path.Index,[..ports.Order()]);
        return await current.SshSockets(grant).ConfigureAwait(false);
    }
    private async Task Forward(Stream pipe,CancellationToken ct)
    {
        // Bind before asking for a permit. Keep the socket reserved through
        // removal so a different process cannot inherit the authorized tuple.
        if(switching||!Active)return;
        if(!path.Current()){Cancel("route");return;}
        using var client=path.Bound();
        int port=((IPEndPoint)client.LocalEndPoint!).Port;
        bool added=false;
        try
        {
            await sync.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if(!Active||switching||ports.Count>=SshRoute.MaxConnections||!ports.Add(port))return;
                added=true;
                if(!await Refresh().ConfigureAwait(false)){Cancel("protection");return;}
            }
            finally{sync.Release();}
            ct.ThrowIfCancellationRequested();
            if(!Active||switching)return;
            if(!path.Current()){Cancel("route");return;}
            using(var limit=CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                limit.CancelAfter(TimeSpan.FromSeconds(7));
                await client.ConnectAsync(new IPEndPoint(IPAddress.Parse(path.Target),SshRoute.ServerPort),limit.Token).ConfigureAwait(false);
            }
            if(!path.Current()||!SshRoute.Pinned(client,path.Index)||client.LocalEndPoint is not IPEndPoint actual||actual.Address.ToString()!=path.Source||actual.Port!=port)
            {Cancel("route");return;}
            using var stream=new NetworkStream(client,ownsSocket:false);
            await Pump(stream,pipe,ct).ConfigureAwait(false);
        }
        finally
        {
            if(added)
            {
                try{client.Shutdown(SocketShutdown.Both);}catch{}
                await sync.WaitAsync().ConfigureAwait(false);
                try
                {
                    ports.Remove(port);
                    if(!await Refresh().ConfigureAwait(false)&&tunnel!=null&&!switching)Cancel("protection");
                }
                finally{sync.Release();}
            }
        }
    }
    internal static async Task Pump(Stream server,Stream pipe,CancellationToken ct)
    {
        using var both=CancellationTokenSource.CreateLinkedTokenSource(ct);
        var toPeer=server.CopyToAsync(pipe,32768,both.Token);
        var toServer=pipe.CopyToAsync(server,32768,both.Token);
        await Task.WhenAny(toPeer,toServer).ConfigureAwait(false);
        both.Cancel();
        try{await Task.WhenAll(toPeer,toServer).ConfigureAwait(false);}
        catch(Exception e) when(e is IOException or OperationCanceledException or ObjectDisposedException or SocketException){}
    }
}
