using Microsoft.Win32;
using System.ComponentModel;
namespace FlowRoute;

internal sealed record ManualProxy(bool Enabled,string Server,string Bypass,bool Auto,bool Managed)
{
    public string Summary => Auto ? "自动配置 / PAC" : !Enabled ? "未启用" :
        LocalPort>0 ? $"127.0.0.1:{LocalPort}" : "自定义系统代理";
    public int LocalPort
    {
        get
        {
            var m=Regex.Match(Server,@"\A(?:http://)?(?:127\.0\.0\.1|localhost):(\d{1,5})/?\z",RegexOptions.IgnoreCase);
            return m.Success && int.TryParse(m.Groups[1].Value,out var p) && p is >0 and <65536 ? p : 0;
        }
    }
    internal bool Skips(string host,int port)
    {
        foreach(var item in Bypass.Split(';',StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries))
        {
            if (item.Equals("<local>",StringComparison.OrdinalIgnoreCase) && !host.Contains('.') && !host.Contains(':')) return true;
            if (item.Length>512) continue;
            string pattern=@"\A"+Regex.Escape(item).Replace(@"\*",".*").Replace(@"\?",".")+@"\z";
            const RegexOptions opts=RegexOptions.IgnoreCase|RegexOptions.CultureInvariant|RegexOptions.NonBacktracking;
            if(Regex.IsMatch(host,pattern,opts)||Regex.IsMatch(host+":"+port,pattern,opts)) return true;
        }
        return false;
    }
}
internal static class ProxySettings
{
    private const string Internet=@"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string Restrictions=@"Software\Policies\Microsoft\Internet Explorer\Control Panel";
    private const string Policy=@"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
    internal static ManualProxy Read()
    {
        using var settings=Registry.CurrentUser.OpenSubKey(Internet);
        using var cons=settings?.OpenSubKey("Connections");
        bool auto=cons?.GetValue("DefaultConnectionSettings") is byte[] flags && flags.Length>8 && (flags[8]&12)!=0;
        auto |= !string.IsNullOrWhiteSpace(settings?.GetValue("AutoConfigURL") as string);
        using var user=Registry.CurrentUser.OpenSubKey(Restrictions);
        using var pc=Registry.LocalMachine.OpenSubKey(Restrictions);
        using var machine=Registry.LocalMachine.OpenSubKey(Policy);
        bool managed=user?.GetValue("Proxy") is 1 || pc?.GetValue("Proxy") is 1 || machine?.GetValue("ProxySettingsPerUser") is 0;
        return new(settings?.GetValue("ProxyEnable") is 1,settings?.GetValue("ProxyServer") as string??"",
            settings?.GetValue("ProxyOverride") as string??"",auto,managed);
    }
    [DllImport("wininet.dll",EntryPoint="InternetSetOptionW",SetLastError=true)]
    private static extern bool Set(IntPtr internet,int option,IntPtr value,int length);
    // INTERNET_PER_CONN_OPTIONW uses an 8-byte union, INTERNET_PER_CONN_OPTION_LISTW is 32 bytes on x64.
    private static void Write(bool enabled,string server)
    {
        IntPtr mem=Marshal.AllocHGlobal(64), str=Marshal.StringToHGlobalUni(server);
        try
        {
            Marshal.Copy(new byte[64],0,mem,64);
            Marshal.WriteInt32(mem,32);
            Marshal.WriteInt32(mem,16,2);
            Marshal.WriteIntPtr(mem,24,mem+32);
            Marshal.WriteInt32(mem,32,1);
            Marshal.WriteInt32(mem,40,enabled ? 3 : 1);
            Marshal.WriteInt32(mem,48,2);
            Marshal.WriteIntPtr(mem,56,str);
            if (!Set(IntPtr.Zero,75,mem,32)) throw new Win32Exception(Marshal.GetLastWin32Error());
            Set(IntPtr.Zero,39,IntPtr.Zero,0);
            Set(IntPtr.Zero,37,IntPtr.Zero,0);
        }
        finally { Marshal.FreeHGlobal(mem); Marshal.FreeHGlobal(str); }
    }
    private sealed record Lease(int Pid,string Nonce,string Owned,ManualProxy Before);
    private static string Journal=>Data.FileName("proxy-session.json");
    internal static bool Owned(ManualProxy current,string endpoint) => current.Enabled && current.Server==endpoint && !current.Auto && !current.Managed;

    internal static void Attach(int port,ManualProxy expected)
    {
        var before=Read();
        if(before!=expected) throw new InvalidOperationException("系统代理已变化，请先停止分流后重新启动。");
        if(before.Auto||before.Managed) throw new InvalidOperationException("系统代理受策略或自动配置管理，无法接管。");
        if(before.Enabled && before.LocalPort==0) throw new InvalidOperationException("仅支持接管未启用或单一本地 HTTP 代理的系统。");
        if(before.Enabled && before.LocalPort==port) throw new InvalidOperationException("本地端口与系统代理冲突。");
        if(File.Exists(Journal)) throw new InvalidOperationException("存在待恢复的代理会话，请先重启 CakeNet。");
        string endpoint="127.0.0.1:"+port;
        var lease=new Lease(Environment.ProcessId,Data.Id(),endpoint,before);
        Data.Write(Journal,lease);
        try
        {
            var psi=new ProcessStartInfo(Environment.ProcessPath!){ UseShellExecute=false,CreateNoWindow=true };
            psi.ArgumentList.Add("--proxy-guard");
            psi.ArgumentList.Add(lease.Pid.ToString());
            psi.ArgumentList.Add(lease.Nonce);
            using var guard=Process.Start(psi)??throw new IOException("无法启动恢复进程。");
            if(Read()!=before) throw new IOException("系统代理刚刚发生变化，未接管。");
            Write(true,endpoint);
            if(!Owned(Read(),endpoint)) throw new IOException("系统未接受代理设置。");
        }
        catch { Recover(); throw; }
    }
    internal static void Recover(string? nonce=null)
    {
        using var mutex=new Mutex(false,@"Local\FlowRoute.ProxyRestore");
        bool entered;
        try { entered=mutex.WaitOne(3000); } catch(AbandonedMutexException){entered=true;}
        if(!entered) throw new IOException("恢复进程正在工作，请稍后再试。");
        try
        {
            if(!File.Exists(Journal)) return;
            var lease=Data.Read<Lease>(Journal);
            if(nonce!=null && lease.Nonce!=nonce) return;
            if(!Regex.IsMatch(lease.Owned,@"^127\.0\.0\.1:\d{1,5}$")) throw new InvalidDataException("无法校验代理会话。");
            var current=Read();
            if(Owned(current,lease.Owned))
            {
                Write(lease.Before.Enabled,lease.Before.Server);
                if(Owned(Read(),lease.Owned)) throw new IOException("Windows 未恢复原代理，请检查系统设置。");
            }
            File.Delete(Journal);
        }
        finally { mutex.ReleaseMutex(); }
    }
    internal static void Guard(int pid,string nonce)
    {
        try
        {
            using var owner=Process.GetProcessById(pid);
            while(!owner.WaitForExit(1000))
            {
                if(!File.Exists(Journal) || Data.Read<Lease>(Journal).Nonce!=nonce) return;
            }
        }
        catch (ArgumentException) { }
        catch { return; }
        for(int i=0;i<3;i++){try { Recover(nonce);return; } catch { Thread.Sleep(500); }}
    }
}
