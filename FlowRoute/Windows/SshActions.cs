namespace FlowRoute;

internal static class SshCommand
{
    internal static string User(string value)
    {
        if(value.Length!=0&&!Regex.IsMatch(value,@"\A[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}\z",RegexOptions.CultureInvariant))
            throw new InvalidDataException("用户名只能包含英文字母、数字、下划线、点、加号和短横线，最多 128 个字符。");
        return value;
    }
    internal static string Profile(string value,bool alias)
    {
        if(alias&&(value.Length==0||IPAddress.TryParse(value,out _)))
            throw new InvalidDataException("请填写 Mac 已有的 SSH 别名，例如 lab-server。");
        return User(value);
    }
    internal static string Mask(string target)
    {
        var parts=SshRoute.Check(target).Split('.');
        return parts[0]+".•••.•••."+parts[3];
    }
    // Request that Windows exclude the target, user and entry address
    // from both history and cloud sync. This cannot control other readers.
    internal static System.Windows.DataObject ForClipboard(string command)
    {
        var data=new System.Windows.DataObject();
        data.SetText(command,System.Windows.TextDataFormat.UnicodeText);
        data.SetData("ExcludeClipboardContentFromMonitorProcessing",new MemoryStream([1]),false);
        return data;
    }
    private const string Guard=" -S none -o ProxyCommand=none -o ClearAllForwardings=yes -o PermitLocalCommand=no -o ServerAliveInterval=30 -o ServerAliveCountMax=6 -o StrictHostKeyChecking=ask -o HostKeyAlias=";
    internal static string BuildSaved(string self,SshProfile session)
    {
        session.Checked();
        SshRoute.Check(session.Address);
        string host=MeshSnapshot.IsIdentity(self)?"127.0.0.1":throw new InvalidDataException("请先核对配对设备。");
        string flags=session.Flags;
        string options=flags==""?"":" -"+flags;
        if(!flags.Contains('A'))options+=" -a";
        if(!flags.Contains('Y'))options+=flags.Contains('X')?" -o ForwardX11Trusted=no":" -x";
        // Match the Mac's existing Host / IdentityFile rules and verify the
        // original server's host key. The Mac accepts SSH only on loopback.
        return "ssh"+options+Guard+session.Host+" -p 2222 -o CanonicalizeHostname=no -o HostName="+host+
            " "+session.Login+"@"+session.Host;
    }
    internal static string Build(string self,string target,string user,bool alias=false)
    {
        var host=MeshSnapshot.IsIdentity(self)?"127.0.0.1":throw new InvalidDataException("请先核对配对设备。");
        string login=Profile(user,alias);
        // Force this connection to the selected entry while retaining the
        // Mac's own identity configuration. Do not reuse a multiplexed SSH
        // session, agent forwarding or forwards defined for another route.
        return "ssh -a -x"+Guard+SshRoute.Check(target)+
            " -p 2222 "+(alias?"-o HostName="+host+" "+login:(login==""?"":login+"@")+host);
    }
}

internal sealed partial class NativeLink
{
    private volatile SshBroker? ssh;
    internal SshBroker? Broker=>ssh;
    internal bool SharingSsh=>ssh?.Active==true;
    internal SshLink? Ssh=>SharingSsh&&IsOpen?last.Ssh:null;
    internal void RevokeSsh(string reason="")=>ssh?.Cancel(reason);
    private MeshSnapshot CheckSsh(MeshSnapshot state)
    {
        var local=ssh;
        if(local==null)return state with {Ssh=null,SshPeer=""};
        if(state.Ssh is {Active:true} live&&state.State=="running"&&state.Self is {Expired:false}&&
            (state.Connected||live.Issue=="reconnecting")&&state.SshPeer==local.Device&&local.Active)
            return state with {Ssh=live with{Target=SshCommand.Mask(local.Target),Minutes=local.Minutes}};
        local.Cancel();
        string why=local.Issue!=""?local.Issue:state.Ssh is {Active:false} ended?ended.Issue:"offline";
        return state with {Ssh=new(false,0,why),SshPeer=""};
    }
    internal async Task StartSsh(MeshPeer target,SshRoute path,string login,bool alias,Tunnel? tunnel,SshProfile? profile)
    {
        SshCommand.Profile(login,alias);
        if(profile!=null&&(alias||profile.Checked().Address!=path.Target||profile.Login!=login))throw NotReady();
        if(target.Platform!="macOS"||!target.Online||SharingSsh||!path.Current()||tunnel!=null&&(!tunnel.Alive||tunnel.Held))throw NotReady();
        var q=Request("sshStart",target.Address,enable:true);
        if(q.Peer!=target.DeviceId)throw NotReady();
        if(ssh is { } old)await old.Completion;
        try
        {
            await Run(w=>{
                var broker=new SshBroker(w.Id,path,login,alias,q.Peer,tunnel,profile);
                ssh=broker;
                var reply=w.Call(new{q.Op,q.Self,q.Peer,q.Address,q.Enable,Broker=broker.Ticket});
                if(!broker.Active||reply.GetProperty("port").GetInt32()!=SshRoute.EntryPort)throw new LinkRefusal();
                return true;
            });
        }
        catch
        {
            RevokeSsh();
            throw new InvalidOperationException("SSH 未开启。请确认 Mac 在线、内网路径可用，且没有其他通道占用专用端口 2222。");
        }
    }
    internal async Task StopSsh()
    {
        var local=ssh;
        local?.Cancel();
        if(local!=null)await local.Completion;
        ssh=null;
        last=last with{Ssh=null,SshPeer=""};
        if(IsOpen)await Run(w=>w.Call(new{op="sshStop"}));
    }
    internal string MacCommand(MeshPeer target)
    {
        var local=ssh;
        if(local==null||!local.Active||!IsOpen||!last.Connected||last.Ssh is not {Active:true,Issue:not "reconnecting"}||target.Platform!="macOS"||
            target.DeviceId!=last.SshPeer||target.DeviceId!=local.Device||!target.Online)throw NotReady();
        if(local.Profile is { } profile)return SshCommand.BuildSaved(last.Self!.DeviceId,profile);
        return SshCommand.Build(last.Self!.DeviceId,local.Target,local.Login,local.Alias);
    }
}
