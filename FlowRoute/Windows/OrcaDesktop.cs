namespace FlowRoute;

// Discover the live desktop from its socket. Never open Orca's settings,
// environment store, devices file, access links, installation key or tokens.
internal sealed class OrcaDesktop : IDisposable
{
    internal const int Port=6768;
    internal const string Loopback="127.0.0.1:17668";
    private readonly Process process;
    private readonly FileStream file;
    internal int Pid=>process.Id;
    internal long Birth {get;}
    private OrcaDesktop(Process p,FileStream image,long birth){process=p;file=image;Birth=birth;}
    internal static string PrivateEndpoint(string ip)=>MeshSnapshot.Address(ip)+":6768";
    internal static bool SupportedPath(string path)
    {
        if(!Path.IsPathFullyQualified(path))return false;
        var home=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var program=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        return new[]{Path.Combine(home,"Programs","Orca","Orca.exe"),Path.Combine(program,"Orca","Orca.exe")}
            .Any(f=>string.Equals(f,path,StringComparison.OrdinalIgnoreCase));
    }
    internal static bool Signed(FileStream stream)
    {
        if(!SupportedPath(stream.Name)||!VerifiedPublisher.Matches(stream,"SignPath Foundation"))return false;
        var info=FileVersionInfo.GetVersionInfo(stream.Name);
        return info.ProductName=="Orca"&&string.Equals(info.CompanyName,"stablyai",StringComparison.OrdinalIgnoreCase);
    }
    private static InvalidOperationException Unavailable()=>new("请先打开本机的 Orca 桌面版。需要使用官方安装包和默认端口 6768。");
    internal static OrcaDesktop Inspect()
    {
        Process? p=null;FileStream? image=null;
        try
        {
            int pid=ProcessMap.Owner(Port);
            if(pid<=0)throw Unavailable();
            p=Process.GetProcessById(pid);
            using var me=Process.GetCurrentProcess();
            if(p.SessionId!=me.SessionId||p.HasExited)throw Unavailable();
            long birth=p.StartTime.ToFileTimeUtc();
            var path=p.MainModule?.FileName??"";
            if(!SupportedPath(path))throw Unavailable();
            if(File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)||
               File.GetAttributes(Path.GetDirectoryName(path)!).HasFlag(FileAttributes.ReparsePoint))throw Unavailable();
            image=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(!Signed(image)||p.HasExited||ProcessMap.Owner(Port)!=pid)throw Unavailable();
            return new(p,image,birth);
        }
        catch
        {
            image?.Dispose();p?.Dispose();throw Unavailable();
        }
    }
    public void Dispose(){file.Dispose();process.Dispose();}
}

internal sealed partial class EmbeddedTailscale
{
    internal OrcaLink? Orca=>IsOpen?last.Orca:null;
    internal async Task StartOrca(MeshPeer target,bool shared)
    {
        if(target.Platform!="macOS"||!target.Online||Orca?.Active==true)throw NotReady();
        var q=Request("orcaStart",target.Address,enable:shared);
        if(q.Peer!=target.DeviceId)throw NotReady();
        using var desktop=await Task.Run(OrcaDesktop.Inspect);
        var result=await Run(w=>w.Call(new{q.Op,q.Self,q.Peer,q.Owner,q.Address,q.Enable,desktop.Pid,desktop.Birth}));
        if(!result.GetProperty("started").GetBoolean())
            throw new InvalidOperationException(result.GetProperty("reason").GetString() switch {
                "busy"=>"本机 Orca 通道端口 17668 已被占用。请关闭冲突程序，再试一次。",
                "offline"=>"Mac 的连接或设备身份已变化。请刷新设备列表。",
                "app"=>"未能核对本机 Orca，请确认它正在使用默认端口 6768。",
                _=>"Orca 通道没有启动。请先停止已有的通道，并检查 Mac 是否在线。"
            });
    }
    internal async Task StopOrca()
    {
        if(!IsOpen)return;
        await Run(w=>w.Call(new{op="orcaStop"}));
        last=last with{Orca=null,OrcaPeer=""};
    }
    internal string PairingAddress(MeshPeer target,bool shareWindows)
    {
        if(!IsOpen||!last.Connected||last.Orca is not {Active:true} info||target.Platform!="macOS"||
           target.DeviceId!=last.OrcaPeer||shareWindows&&!info.Shared)throw NotReady();
        return shareWindows?OrcaDesktop.PrivateEndpoint(last.Self!.Address):OrcaDesktop.Loopback;
    }
}
