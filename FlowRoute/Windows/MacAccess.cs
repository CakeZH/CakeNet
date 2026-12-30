using Microsoft.Win32.SafeHandles;

namespace FlowRoute;

// Terminal login only. Web access uses a separate origin-scoped grant.
internal sealed record MacRequest(string User)
{
    internal MacRequest Checked()
    {
        if(!Regex.IsMatch(User,@"\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z",RegexOptions.CultureInvariant))
            throw new InvalidDataException("请填写 Mac 的短账户名，不要填写密码。");
        return this;
    }
    internal static string Client=>Path.Combine(Environment.SystemDirectory,"OpenSSH","ssh.exe");
    internal ProcessStartInfo Command(string peer,int entry)
    {
        Checked();
        if(entry is <1024 or >65535)
            throw new InvalidDataException("无法确认本机端口。");
        var info=new ProcessStartInfo(Client){UseShellExecute=false,WorkingDirectory=Environment.SystemDirectory};
        info.Environment.Remove("SSH_ASKPASS");
        info.Environment["SSH_ASKPASS_REQUIRE"]="never";
        void Add(params string[] args){foreach(var part in args)info.ArgumentList.Add(part);}
        // Ignore user profiles so a pre-existing proxy, forwarding or local
        // command cannot redirect the new session. Windows owns all prompts.
        Add("-F","none","-S","none","-a","-x","-e","none","-o","PermitLocalCommand=no",
            "-o","ProxyCommand=none","-o","CanonicalizeHostname=no","-o","StrictHostKeyChecking=ask",
            "-o","HashKnownHosts=yes","-o","HostKeyAlias="+MeshSnapshot.HostAlias(peer),
            "-o","ServerAliveInterval=30","-o","ServerAliveCountMax=6","-o","ConnectTimeout=20",
            "-p",entry.ToString(CultureInfo.InvariantCulture),"-l",User);
        Add("-o","ClearAllForwardings=yes");
        Add("127.0.0.1");
        return info;
    }
}
internal sealed record MacView(string Name,bool Waiting);

internal sealed class MacAccess
{
    private readonly CancellationTokenSource stop=new(TimeSpan.FromHours(8));
    private readonly SshPipes pipes;
    private readonly string name;
    private int used;
    internal bool Active=>!stop.IsCancellationRequested;
    internal string Ticket=>pipes.Ticket;
    internal Task Completion {get;}
    internal void Cancel()=>stop.Cancel();
    internal MacView? View(bool waiting)=>Active?new(name,waiting):null;
    private MacAccess(int pid,string displayName,Process terminal,SafeFileHandle job,TcpClient client)
    {
        name=displayName;
        pipes=new(pid,stop,async(pipe,ct)=>{
            if(Interlocked.Exchange(ref used,1)!=0)return;
            try{await SshBroker.Pump(client.GetStream(),pipe,ct).ConfigureAwait(false);}
            finally{Cancel();}
        });
        Completion=Finish();
        async Task Finish()
        {
            try{await pipes.Completion.ConfigureAwait(false);}
            finally{client.Dispose();job.Dispose();terminal.Dispose();}
        }
    }
    internal static async Task<MacAccess> Open(int pid,MeshPeer peer,MacRequest options)
    {
        if(pid<=0||!peer.Online||peer.Platform!="macOS"||peer.Expired)throw new InvalidOperationException("请重新选择在线 Mac。");
        options.Checked();
        string path=MacRequest.Client;
        if(!File.Exists(path)||File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)||
            File.GetAttributes(Path.GetDirectoryName(path)!).HasFlag(FileAttributes.ReparsePoint))
            throw new InvalidOperationException("请先在 Windows「可选功能」安装系统 OpenSSH 客户端。");
        using var image=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        using var entry=new TcpListener(IPAddress.Loopback,0);
        entry.ExclusiveAddressUse=true;
        entry.Start(1);
        int port=((IPEndPoint)entry.LocalEndpoint).Port;
        using var timeout=new CancellationTokenSource(7000);
        var terminal=Process.Start(options.Command(peer.DeviceId,port))??throw new IOException();
        SafeFileHandle? job=null;
        TcpClient? client=null;
        try
        {
            job=Engine.AttachJob(terminal);
            client=await entry.AcceptTcpClientAsync(timeout.Token).ConfigureAwait(false);
            entry.Stop();
            if(client.Client.RemoteEndPoint is not IPEndPoint from||!from.Address.Equals(IPAddress.Loopback)||
                terminal.HasExited||ProcessMap.Owner(from.Port,port)!=terminal.Id||terminal.HasExited)
                throw new IOException();
            return new(pid,peer.Name,terminal,job,client);
        }
        catch
        {
            client?.Dispose();job?.Dispose();terminal.Dispose();
            throw new InvalidOperationException("系统 OpenSSH 没有连接本次入口。请检查客户端和本机端口。");
        }
    }
}
internal sealed partial class NativeLink
{
    private volatile MacAccess? mac;
    internal MacView? Mac=>IsOpen?mac?.View(last.MacWaiting):null;
    internal bool UsingMac=>mac?.Active==true;
    internal void RevokeMac()=>mac?.Cancel();
    internal async Task StopMac()
    {
        var active=mac;
        active?.Cancel();
        if(active!=null)await active.Completion;
        mac=null;
        if(IsOpen)await Run(w=>w.Call(new{op="macStop"}));
    }
    internal async Task StartMac(MeshPeer target,MacRequest options)
    {
        if(!last.CanMac||UsingMac||target.Platform!="macOS"||!target.Online||!IsOpen)throw NotReady();
        var q=Request("macStart",target.Address,enable:true);
        if(target.DeviceId!=q.Peer)throw NotReady();
        if(mac!=null)await StopMac();
        var current=await MacAccess.Open(worker!.Id,target,options);
        mac=current;
        try
        {
            await Run(w=>w.Call(new{q.Op,q.Self,q.Peer,q.Address,q.Enable,Broker=current.Ticket}));
            if(!current.Active)throw NotReady();
        }
        catch
        {
            current.Cancel();
            throw new InvalidOperationException("未能连接 Mac。请检查「远程登录」、账户授权和设备访问策略。");
        }
    }
}
