using Microsoft.Win32.SafeHandles;
using System.IO.Pipes;
using System.Security.Principal;
using System.Security.AccessControl;
using System.Security.Cryptography;
namespace FlowRoute;

internal sealed partial class Tunnel : IDisposable
{
    [DllImport("kernel32.dll")] private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out int pid);
    [DllImport("kernel32.dll")] private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out int pid);
    private NamedPipeServerStream? control;
    private Process? worker;
    private const string DriverSha="E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE";
    private const byte Connected=1,ProbeFailed=2,ProtectionLost=3,Stopped=4,StartupFailed=5;
    private volatile byte state;
    internal event Action<bool>? Changed;
    internal bool DeviceDirect {get;private set;}
    internal bool CleanupPending {get;private set;}
    internal bool Alive=>state!=Stopped&&worker is {HasExited:false} && control is {IsConnected:true};
    internal bool Held=>state is ProbeFailed or ProtectionLost or StartupFailed;
    internal string Message=>state switch{
        ProbeFailed=>"节点或加密解析未通过检查。正在拦截外联，请关闭代理后换个节点。",
        StartupFailed=>"网络保护已启动，但专用网卡未就绪。请关闭代理后检查其他 VPN。",
        ProtectionLost=>"连接或网络设置发生变化。正在拦截外联，请关闭代理后重新开启。",
        _=>""
    };
    internal async Task Open(TunnelPlan plan)
    {
        DeviceDirect=plan.Selective&&plan.LocalLink;
        string token=Data.Id();
        control=new NamedPipeServerStream("CakeNet-"+token,PipeDirection.InOut,1,PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);
        try
        {
            var command=new ProcessStartInfo(Environment.ProcessPath!) {UseShellExecute=true,Verb="runas",WindowStyle=ProcessWindowStyle.Hidden};
            command.ArgumentList.Add("--device-session");
            command.ArgumentList.Add(Environment.ProcessId.ToString());
            command.ArgumentList.Add(token);
            worker=await Task.Run(()=>Process.Start(command))??throw new InvalidOperationException("网络保护组件没有启动。");
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(42));
            var ct=timeout.Token;
            Task accepted=control.WaitForConnectionAsync(ct);
            while(!accepted.IsCompleted)
            {
                if(worker.HasExited)throw new IOException("无法建立保护会话，请使用本机管理员账户。");
                await Task.WhenAny(accepted,Task.Delay(150,ct));
            }
            await accepted;
            if(!GetNamedPipeClientProcessId(control.SafePipeHandle,out int actual)||actual!=worker.Id)
                throw new IOException("无法验证网络保护组件。");
            var bytes=JsonSerializer.SerializeToUtf8Bytes(plan,Data.Json);
            try
            {
                await control.WriteAsync(BitConverter.GetBytes(bytes.Length),ct);
                await control.WriteAsync(bytes,ct);
            }
            finally{CryptographicOperations.ZeroMemory(bytes);}
            var buffer=new byte[1];
            await control.ReadExactlyAsync(buffer,ct);
            state=buffer[0];
            if(state!=Connected&&!Held)throw new IOException("Windows 未能启用网络保护。请检查其他 VPN 或防火墙设置。");
            _=Watch(control);
        }
        catch(System.ComponentModel.Win32Exception e) when(e.NativeErrorCode==1223)
        {Dispose();throw new InvalidOperationException("已取消管理员授权，代理保持关闭。");}
        catch(OperationCanceledException){Dispose();throw new IOException("开启超时，已取消。");}
        catch(EndOfStreamException){Dispose();throw new IOException("无法建立保护会话，请检查其他 VPN 或网络设置。");}
        catch{Dispose();throw;}
    }
    private async Task Watch(NamedPipeServerStream pipe)
    {
        byte[] buffer=new byte[1];
        try
        {
            while(await pipe.ReadAsync(buffer.AsMemory()).ConfigureAwait(false)==1)
            {
                if(buffer[0] is Granted or Refused){Reply(buffer[0]==Granted);continue;}
                if(buffer[0]!=ProtectionLost)break;
                state=ProtectionLost;
                Reply(false);
                Changed?.Invoke(false);
            }
        }
        catch(Exception e) when(e is IOException or InvalidOperationException or OperationCanceledException){ }
        finally{state=Stopped;Reply(false);Changed?.Invoke(true);}
    }
    public void Dispose()
    {
        control?.Dispose();control=null;
        try {CleanupPending=worker!=null&&!worker.WaitForExit(6000);}catch {CleanupPending=true;}
        worker?.Dispose();worker=null;
    }

    private static string Extract(string dir,string name,string resource,string sha)
    {
        var path=Path.Combine(dir,name);
        using var source=typeof(Tunnel).Assembly.GetManifestResourceStream(resource)??throw new InvalidDataException();
        using var target=File.Open(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
        source.CopyTo(target);target.Position=0;
        if(Convert.ToHexString(SHA256.HashData(target))!=sha)throw new InvalidDataException();
        return path;
    }
    private static DirectoryInfo CreatePrivateDirectory()
    {
        var temp=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"Temp");
        var info=new DirectoryInfo(Path.Combine(temp,"CakeNet-"+Data.Id()));
        var acl=new DirectorySecurity();
        acl.SetAccessRuleProtection(true,false);
        foreach(var sid in new[]{WellKnownSidType.BuiltinAdministratorsSid,WellKnownSidType.LocalSystemSid})
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid,null),FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        info.Create(acl);
        return info;
    }
    // Keep checking the local route and guards while a periodic DNS probe is in flight.
    // Do not let a slow resolver delay a requested stop or mask an exited proxy process.
    internal static async Task MonitorSession(Task stop,Task coreExit,Func<bool> intact,Func<CancellationToken,Task<bool>> probe,
        int pollMs=1500,int intervalMs=60000)
    {
        using var cancel=new CancellationTokenSource();
        Task<bool>? pending=null;
        long next=Environment.TickCount64+intervalMs;
        try
        {
            while(!stop.IsCompleted)
            {
                await Task.WhenAny(stop,coreExit,Task.Delay(pollMs));
                if(stop.IsCompleted)return;
                if(coreExit.IsCompleted||!intact())throw new IOException();
                if(pending is {IsCompleted:true})
                {
                    if(!await pending)throw new IOException();
                    pending=null;
                    next=Environment.TickCount64+intervalMs;
                }
                if(pending==null&&Environment.TickCount64>=next)pending=probe(cancel.Token);
            }
        }
        finally{cancel.Cancel();}
    }
    private static Adapter? CurrentTunnel(Adapter? physical)
    {
        var adapters=Networks.Adapters();
        var routes=Routes.Read(adapters);
        if(!ProtectedMesh.Intact(adapters,routes))return null;
        if(physical!=null&&(!TunnelPlan.SameUplink(physical,adapters,routes)||!Routes.IsSimpleInterface(physical.Index,2)))return null;
        var tun=TunnelPlan.Installed(adapters,routes);
        return tun!=null&&TunnelPlan.IsDefault(tun.Index)?tun:null;
    }
    internal static async Task Serve(int pid,string token)
    {
        if(!Guid.TryParseExact(token,"N",out _)||!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))return;
        using var parent=Process.GetProcessById(pid);
        if(!string.Equals(parent.MainModule?.FileName,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase))return;
        using var pipe=new NamedPipeClientStream(".","CakeNet-"+token,PipeDirection.InOut,
            PipeOptions.Asynchronous,TokenImpersonationLevel.Identification);
        using var timeout=new CancellationTokenSource(10000);
        await pipe.ConnectAsync(timeout.Token);
        if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out int server)||server!=pid)return;
        byte[] size=new byte[4];await pipe.ReadExactlyAsync(size,timeout.Token);
        int len=BitConverter.ToInt32(size);
        if(len is <10 or >1_000_000)return;
        var content=new byte[len];
        TunnelPlan plan;
        try
        {
            await pipe.ReadExactlyAsync(content,timeout.Token);
            plan=JsonSerializer.Deserialize<TunnelPlan>(content,Data.Json)??throw new InvalidDataException();
        }
        finally{CryptographicOperations.ZeroMemory(content);}
        var snapshot=Networks.Snapshot();
        var config=plan.Build(snapshot);
        TunnelPlan.CheckBase(snapshot);
        var physical=plan.Selective?TunnelPlan.Base(snapshot):null;
        var folder=CreatePrivateDirectory();
        try
        {
            var exe=Extract(folder.FullName,"xray.exe","FlowRoute.Xray.bin",Engine.Sha256);
            Extract(folder.FullName,"wintun.dll","FlowRoute.Wintun.bin",DriverSha);
            if(parent.HasExited)return;
            var start=Engine.Command(false,exe);
            start.Environment.Clear();
            foreach(string key in new[]{"SystemRoot","SystemDrive","WINDIR","TEMP","TMP"})
                start.Environment[key]=Environment.GetEnvironmentVariable(key);
            start.Environment["PATH"]=Environment.SystemDirectory;
            var requests=new SocketRequests(pipe);
            var disconnected=requests.Listen();
            var parentExit=parent.WaitForExitAsync();
            Task stop=Task.WhenAny(disconnected,parentExit);
            using var guard=new TrafficGuard();
            if(!guard.Healthy()||stop.IsCompleted)return;
            byte failure=StartupFailed;
            try
            {
                using var proc=Process.Start(start)??throw new InvalidOperationException();
                try
                {
                    using var job=Engine.AttachJob(proc);
                    await Engine.Deliver(proc,config);
                    var coreExit=proc.WaitForExitAsync();
                    Adapter? tun=null;
                    for(int i=0;i<90&&!proc.HasExited&&!stop.IsCompleted;i++)
                    {
                        await Task.Delay(150);
                        tun=CurrentTunnel(physical);
                        if(tun!=null)break;
                    }
                    if(stop.IsCompleted)return;
                    if(tun==null||proc.HasExited)throw new IOException();
                    failure=ProbeFailed;
                    guard.Connect(tun.Index,IPAddress.Parse(plan.Endpoint),plan.First.Port);
                    if(!guard.Healthy())throw new IOException();
                    using var cancel=new CancellationTokenSource();
                    var check=ProtectedDns.InitialCheck(tun.Index,plan.WarmDns,cancel.Token);
                    await Task.WhenAny(check,coreExit,stop);
                    if(stop.IsCompleted||proc.HasExited)
                    {
                        cancel.Cancel();
                        if(stop.IsCompleted)return;
                        throw new IOException();
                    }
                    if(!await check||CurrentTunnel(physical)?.Index!=tun.Index||!guard.Healthy())throw new IOException();
                    if(physical!=null)
                    {
                        // No local traffic is admitted until the same node and DNS
                        // readiness checks as the full profile have succeeded.
                        guard.Selective(tun.Index,plan,physical.Index,exe);
                        if(proc.HasExited||!guard.Healthy()||CurrentTunnel(physical)?.Index!=tun.Index)
                            throw new IOException();
                    }
                    var original=TunnelPlan.Base(snapshot);
                    if(plan.Selective&&plan.LocalLink)
                    {
                        requests.EnableDirect(sockets=>{
                            if(!DirectSocket.ValidSet(sockets))return false;
                            if(sockets.Length>0)
                            {
                                if(proc.HasExited||CurrentTunnel(physical)?.Index!=tun.Index)return false;
                                foreach(var group in sockets.GroupBy(s=>s.Target))
                                {
                                    var path=SshRoute.Capture(group.Key);
                                    if(path.Nic!=original.Id||group.Any(s=>!s.Matches(path))||
                                       !snapshot.Routes.Any(r=>r.Nic==original.Id&&r.Network=="0.0.0.0/0"&&r.Gateway==path.DefaultGateway))
                                        return false;
                                }
                            }
                            guard.DirectSockets(tun.Index,original,sockets);
                            return guard.Healthy();
                        });
                        bool UpdateSocket(SshGrant? grant,bool lookup)
                        {
                            if(grant!=null)
                            {
                                if(!grant.Valid||grant.Index!=original.Index||!original.Addresses.Contains(grant.Source))return false;
                                var path=grant.Lookup?SshLanDns.VerifiedPath(grant,snapshot):SshRoute.Capture(grant.Target);
                                if(!grant.Matches(path)||path.Nic!=original.Id||proc.HasExited||
                                   !snapshot.Routes.Any(r=>r.Nic==original.Id&&r.Network=="0.0.0.0/0"&&r.Gateway==path.DefaultGateway)||
                                   CurrentTunnel(physical)?.Index!=tun.Index)return false;
                            }
                            guard.SessionSockets(tun.Index,original,grant,lookup);
                            return guard.Healthy();
                        }
                        requests.Enable(g=>UpdateSocket(g,false));
                        requests.EnableLookup(g=>UpdateSocket(g,true));
                    }
                    try
                    {
                        await pipe.WriteAsync(new byte[]{Connected});
                        failure=ProtectionLost;
                        await MonitorSession(stop,coreExit,
                            ()=>requests.Intact()&&CurrentTunnel(physical)?.Index==tun.Index&&guard.Healthy(),
                            token=>ProtectedDns.Check(tun.Index,token));
                    }
                    finally{requests.Disable();}
                }
                finally
                {
                    if(!proc.HasExited)proc.Kill();
                    proc.WaitForExit(3200);
                }
            }
            catch when(!stop.IsCompleted)
            {
                // Keep blocking independently of the core until the user explicitly switches off.
                guard.Lock();
                if(!guard.Healthy())return;
                await pipe.WriteAsync(new byte[]{failure});
                while(!stop.IsCompleted)
                {
                    await Task.WhenAny(stop,Task.Delay(1500));
                    if(!guard.Healthy())return;
                }
            }
        }
        finally
        {
            foreach(var name in new[]{"wintun.dll","xray.exe"})
                try {File.Delete(Path.Combine(folder.FullName,name));} catch{ }
            try {folder.Delete(false);}catch{ }
        }
    }
}
