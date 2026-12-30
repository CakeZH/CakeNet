namespace FlowRoute;

internal sealed partial class Tunnel
{
    // The authenticated device pipe is already bound to our exact parent and
    // child PIDs. Only the frozen server and the exclusive socket tuples can
    // be updated. No paths, process IDs or packet rules are accepted.
    private const byte Granted=6,Refused=7;
    internal const ushort RenewSockets=ushort.MaxValue,ChangeDirect=65534,RenewDirect=65533,ChangeLookup=65532;
    internal const int MaxDirectLength=12288;
    internal static byte[] DirectMessage(DirectSocket[] sockets)
    {
        if(!DirectSocket.ValidSet(sockets))throw new InvalidDataException("无效的互联套接字。");
        var bytes=JsonSerializer.SerializeToUtf8Bytes(sockets,Data.Json);
        if(bytes.Length>MaxDirectLength)throw new InvalidDataException();
        return [..BitConverter.GetBytes(ChangeDirect),..BitConverter.GetBytes((ushort)bytes.Length),..bytes];
    }
    internal Task<bool> UpdateDirect(DirectSocket[] sockets)=>SendSockets(DirectMessage(sockets));
    internal Task<bool> KeepDirect()=>SendSockets(BitConverter.GetBytes(RenewDirect));
    internal const int LeaseMs=15000,LookupMs=5000;
    private readonly SemaphoreSlim commands=new(1,1);
    private TaskCompletionSource<bool>? confirmation;
    private volatile bool commandFault;

    internal static byte[] SocketMessage(SshGrant? grant)
    {
        if(grant is {Valid:false} or {Lookup:true})throw new InvalidDataException("SSH 请求无效。");
        var payload=grant==null?Array.Empty<byte>():JsonSerializer.SerializeToUtf8Bytes(grant,Data.Json);
        if(payload.Length>512)throw new InvalidDataException();
        return [..BitConverter.GetBytes((ushort)payload.Length),..payload];
    }
    internal static byte[] LookupMessage(SshGrant? grant)
    {
        if(grant!=null&&(!grant.Valid||!grant.Lookup))throw new InvalidDataException("内网查询请求无效。");
        var payload=grant==null?Array.Empty<byte>():JsonSerializer.SerializeToUtf8Bytes(grant,Data.Json);
        if(payload.Length>512)throw new InvalidDataException();
        return [..BitConverter.GetBytes(ChangeLookup),..BitConverter.GetBytes((ushort)payload.Length),..payload];
    }
    internal Task<bool> LookupSocket(SshGrant? grant)=>SendSockets(LookupMessage(grant));
    internal Task<bool> SshSockets(SshGrant? grant)=>SendSockets(SocketMessage(grant));
    internal Task<bool> RenewSsh()=>SendSockets(BitConverter.GetBytes(RenewSockets));
    private async Task<bool> SendSockets(byte[] message)
    {
        await commands.WaitAsync().ConfigureAwait(false);
        try
        {
            var pipe=control;
            if(commandFault||state!=Connected||pipe==null||!pipe.IsConnected)return false;
            var ack=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            Volatile.Write(ref confirmation,ack);
            using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(6));
            await pipe.WriteAsync(message,limit.Token).ConfigureAwait(false);
            return await ack.Task.WaitAsync(limit.Token).ConfigureAwait(false)&&state==Connected;
        }
        catch
        {
            // Do not let a late reply authorize a later connection.
            commandFault=true;
            return false;
        }
        finally{Volatile.Write(ref confirmation,null);commands.Release();}
    }
    private void Reply(bool allowed)=>Volatile.Read(ref confirmation)?.TrySetResult(allowed);

    internal sealed class SocketRequests(Stream pipe,Func<long>? clock=null)
    {
        private readonly object sync=new();
        private Func<SshGrant?,bool>? update;
        private volatile bool broken;
        private long until,directUntil;
        private Func<DirectSocket[],bool>? direct;
        private void RevokeDirect()
        {
            directUntil=0;
            try{if(direct?.Invoke([])!=true)broken=true;}
            catch{broken=true;}
        }
        private bool ApplyDirect(DirectSocket[]? next)
        {
            lock(sync)
            {
                Expire();
                if(broken||direct==null)return false;
                if(next==null)
                {
                    if(directUntil==0)return false;
                    directUntil=Now+LeaseMs;
                    return true;
                }
                try
                {
                    if(DirectSocket.ValidSet(next)&&direct(next))
                    {
                        directUntil=next.Length==0?0:Now+LeaseMs;
                        return true;
                    }
                }
                catch{}
                RevokeDirect();
                return false;
            }
        }
        private long lookupUntil;
        private Func<SshGrant?,bool>? lookup;
        private void RevokeLookup()
        {
            lookupUntil=0;
            try{if(lookup?.Invoke(null)!=true)broken=true;}
            catch{broken=true;}
        }
        private bool ApplyLookup(SshGrant? grant)
        {
            lock(sync)
            {
                Expire();
                if(broken||lookup==null||grant!=null&&(lookupUntil!=0||!grant.Valid||!grant.Lookup))return false;
                try
                {
                    if(lookup(grant))
                    {
                        lookupUntil=grant==null?0:Now+LookupMs;
                        return true;
                    }
                }
                catch{}
                RevokeLookup();
                return false;
            }
        }
        internal void EnableLookup(Func<SshGrant?,bool> verified)
        {
            lock(sync)lookup=verified;
        }
        private long Now=>clock?.Invoke()??Environment.TickCount64;
        // A stalled parent or a lost acknowledgement must not strand even
        // a single tuple. Renewals cannot create or restore a permission.
        private void Revoke()
        {
            until=0;
            try{if(update?.Invoke(null)!=true)broken=true;}
            catch{broken=true;}
        }
        private void Expire()
        {
            if(until!=0&&Now>=until)Revoke();
            if(directUntil!=0&&Now>=directUntil)RevokeDirect();
            if(lookupUntil!=0&&Now>=lookupUntil)RevokeLookup();
        }
        internal bool Intact()
        {
            lock(sync){Expire();return !broken;}
        }
        private bool Apply(SshGrant? next,bool renewal)
        {
            lock(sync)
            {
                Expire();
                if(broken||update==null)return false;
                if(renewal)
                {
                    if(until==0)return false;
                    until=Now+LeaseMs;
                    return true;
                }
                if(next?.Lookup==true)return false;
                try
                {
                    if(next is not {Valid:false}&&update(next))
                    {
                        until=next==null?0:Now+LeaseMs;
                        return true;
                    }
                }
                catch{}
                Revoke();
                return false;
            }
        }
        internal void Enable(Func<SshGrant?,bool> verified)
        {
            lock(sync)update=verified;
        }
        internal void EnableDirect(Func<DirectSocket[],bool> verified)
        {
            lock(sync)direct=verified;
        }
        internal void Disable()
        {
            // Never let a pending update replace a held protection profile.
            lock(sync)
            {
                if(until!=0)Revoke();
                if(directUntil!=0)RevokeDirect();
                if(lookupUntil!=0)RevokeLookup();
                update=null;direct=null;lookup=null;
            }
        }
        internal async Task Listen()
        {
            var header=new byte[2];
            try
            {
                while(true)
                {
                    await pipe.ReadExactlyAsync(header).ConfigureAwait(false);
                    var count=BitConverter.ToUInt16(header);
                    if(count is ChangeDirect or RenewDirect)
                    {
                        DirectSocket[]? sockets=null;
                        if(count==ChangeDirect)
                        {
                            await pipe.ReadExactlyAsync(header).ConfigureAwait(false);
                            var n=BitConverter.ToUInt16(header);
                            if(n is <2 or >MaxDirectLength)throw new InvalidDataException();
                            var buffer=new byte[n];
                            await pipe.ReadExactlyAsync(buffer).ConfigureAwait(false);
                            sockets=JsonSerializer.Deserialize<DirectSocket[]>(buffer,Data.Json)??throw new InvalidDataException();
                        }
                        bool result=ApplyDirect(sockets);
                        await pipe.WriteAsync(new byte[]{result?Granted:Refused}).ConfigureAwait(false);
                        continue;
                    }
                    bool isLookup=count==ChangeLookup;
                    if(isLookup)
                    {
                        await pipe.ReadExactlyAsync(header).ConfigureAwait(false);
                        count=BitConverter.ToUInt16(header);
                        if(count>512)throw new InvalidDataException();
                    }
                    bool renewal=count==RenewSockets;
                    if(count>512&&!renewal)throw new InvalidDataException();
                    SshGrant? next=null;
                    if(count>0&&!renewal)
                    {
                        var data=new byte[count];
                        await pipe.ReadExactlyAsync(data).ConfigureAwait(false);
                        next=JsonSerializer.Deserialize<SshGrant>(data,Data.Json)??throw new InvalidDataException();
                    }
                    bool accepted=isLookup?ApplyLookup(next):Apply(next,renewal);
                    await pipe.WriteAsync(new byte[]{accepted?Granted:Refused}).ConfigureAwait(false);
                }
            }
            catch(EndOfStreamException){}
            catch(IOException){}
            catch(ObjectDisposedException){}
            catch(Exception)
            {
                // Corrupt framing is not a shutdown request. Enter the held
                // profile and drain until our verified parent actually exits.
                broken=true;
                try{await pipe.CopyToAsync(Stream.Null).ConfigureAwait(false);}catch{}
            }
        }
    }
}
