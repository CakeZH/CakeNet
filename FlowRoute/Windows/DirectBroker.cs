namespace FlowRoute;

// One table per desktop process. Changes are serialized across every HTTP
// connection. SSH uses a separate lease so browser tabs cannot replace it.
internal sealed class DirectTable : IDisposable
{
    private readonly CancellationTokenSource stop=new();
    private readonly SemaphoreSlim gate=new(1,1);
    private readonly Dictionary<DirectSocket,DirectBroker> live=[];
    private volatile bool switching;
    private volatile Tunnel? tunnel;
    internal DirectTable()=>_=Renew();
    internal bool Available=>!switching&&(tunnel==null||tunnel is {Held:false,Alive:true});
    internal void Switching()=>switching=true;
    internal void Direct(){tunnel=null;switching=false;}
    private void Fail()
    {
        foreach(var owner in live.Values.Distinct())owner.Cancel();
    }
    internal async Task Attach(Tunnel value)
    {
        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            tunnel=value;
            if(live.Count>0&&!await value.UpdateDirect([..live.Keys]).ConfigureAwait(false))Fail();
        }
        catch{Fail();}
        finally{switching=false;gate.Release();}
    }
    private async Task Renew()
    {
        try
        {
            using var timer=new PeriodicTimer(TimeSpan.FromMilliseconds(Tunnel.LeaseMs/3));
            while(await timer.WaitForNextTickAsync(stop.Token).ConfigureAwait(false))
            {
                await gate.WaitAsync(stop.Token).ConfigureAwait(false);
                try
                {
                    if(live.Count>0&&!switching&&tunnel is { } t&&
                       !await t.KeepDirect().ConfigureAwait(false)&&t==tunnel&&!switching)Fail();
                }
                catch{Fail();}
                finally{gate.Release();}
            }
        }
        catch(OperationCanceledException){}
    }
    internal async Task<bool> Reserve(DirectSocket socket,DirectBroker owner,CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if(!Available||!owner.Active||!DirectSocket.ValidSet([..live.Keys,socket])||!live.TryAdd(socket,owner))return false;
            try
            {
                if(tunnel==null||await tunnel.UpdateDirect([..live.Keys]).ConfigureAwait(false))return true;
            }
            catch{}
            live.Remove(socket);Fail();owner.Cancel();return false;
        }
        finally{gate.Release();}
    }
    internal async Task Release(DirectSocket socket)
    {
        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if(live.Remove(socket)&&!switching&&tunnel is { } t&&
                !await t.UpdateDirect([..live.Keys]).ConfigureAwait(false)&&t==tunnel&&!switching)Fail();
        }
        catch{Fail();}
        finally{gate.Release();}
    }
    public void Dispose()=>stop.Cancel();
}

internal sealed class DirectBroker
{
    private readonly CancellationTokenSource lifetime=new();
    private readonly SshPipes ipc;
    private readonly DirectTable table;
    private readonly SshRoute route;
    private readonly int destination;
    private readonly DateTime expires;
    internal string Ticket=>ipc.Ticket;
    internal Task Completion=>ipc.Completion;
    internal bool Active=>!lifetime.IsCancellationRequested&&DateTime.UtcNow<expires;
    internal DirectBroker(int child,SshRoute path,int remotePort,DirectTable owner)
    {
        if(!DirectSocket.Destinations.Contains(remotePort)||!path.Current()||!owner.Available)throw new InvalidOperationException("内网路径或代理状态已变化。");
        table=owner;route=path;destination=remotePort;
        expires=remotePort==DirectSocket.DevicePort?DateTime.MaxValue:DateTime.UtcNow.AddHours(8);
        if(remotePort!=DirectSocket.DevicePort)lifetime.CancelAfter(TimeSpan.FromHours(8));
        ipc=new(child,lifetime,Connect);
        _=Watch();
    }
    internal void Cancel()=>lifetime.Cancel();
    private async Task Watch()
    {
        int missing=0;
        try
        {
            using var timer=new PeriodicTimer(TimeSpan.FromSeconds(2));
            while(await timer.WaitForNextTickAsync(lifetime.Token).ConfigureAwait(false))
            {
                if(!Active){Cancel();return;}
                if(route.Current()){missing=0;continue;}
                // On a brief Wi-Fi outage the identity handshake may be
                // retried on the identical route. Site grants are revoked.
                if(destination!=DirectSocket.DevicePort||++missing>=60){Cancel();return;}
            }
        }
        catch(OperationCanceledException){}
        catch{Cancel();}
    }
    private async Task Connect(Stream pipe,CancellationToken ct)
    {
        if(!Active||!table.Available||!route.Current())return;
        using var client=route.Bound();
        int port=((IPEndPoint)client.LocalEndPoint!).Port;
        var socket=new DirectSocket(route.Target,route.Source,route.Index,port,destination);
        if(!await table.Reserve(socket,this,ct).ConfigureAwait(false))return;
        try
        {
            if(!Active||!table.Available||!route.Current())return;
            var endpoint=new IPEndPoint(IPAddress.Parse(route.Target),destination);
            using(var limit=CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                limit.CancelAfter(TimeSpan.FromSeconds(7));
                await client.ConnectAsync(endpoint,limit.Token).ConfigureAwait(false);
            }
            if(!Active||!route.Current()||!SshRoute.Pinned(client,route.Index)||!endpoint.Equals(client.RemoteEndPoint)||
                client.LocalEndPoint is not IPEndPoint address||address.Address.ToString()!=route.Source||address.Port!=port)
            {Cancel();return;}
            using var stream=new NetworkStream(client,ownsSocket:false);
            await SshBroker.Pump(stream,pipe,ct).ConfigureAwait(false);
        }
        finally
        {
            try{client.Shutdown(SocketShutdown.Both);}catch{}
            await table.Release(socket).ConfigureAwait(false);
        }
    }
}
