namespace FlowRoute;
internal static class Program
{
    [STAThread] public static void Main(string[] args)
    {
        if(args.Length==3 && args[0]=="--device-session" && int.TryParse(args[1],out int ownerId))
        {
            try { Tunnel.Serve(ownerId,args[2]).GetAwaiter().GetResult(); }catch {Environment.ExitCode=1;}
            return;
        }
        if(args.Length==3 && args[0]=="--proxy-guard" && int.TryParse(args[1],out int pid))
        {
            ProxySettings.Guard(pid,args[2]);
            return;
        }
        string? capture=null;
#if DEBUG
        if(args.Length==1 && args[0]=="--capture")
        {
            capture=Path.Combine(Environment.CurrentDirectory,"work","qa");
            Directory.CreateDirectory(capture);
            Data.Folder=Path.Combine(capture,"preview-"+Data.Id());
        }
#endif
        string suffix=capture!=null?".Preview":"";
        using var lockHandle=new Mutex(true,@"Local\FlowRoute.Desktop"+suffix,out bool owner);
        using var wake=new EventWaitHandle(false,EventResetMode.AutoReset,@"Local\FlowRoute.Show"+suffix);
        // The mutex name is shared with legacy versions. Explain a version
        // conflict instead of appearing to launch the newly downloaded file.
        var runningVersion=@"Local\CakeNet.Desktop."+SupportSummary.Version+suffix;
        if(!owner)
        {
            wake.Set();
            if(capture==null)
            {
                if(EventWaitHandle.TryOpenExisting(runningVersion,out var same))same.Dispose();
                else System.Windows.MessageBox.Show(
                    "已打开正在运行的 CakeNet，下载的版本尚未启动。\n\n切换版本会断开代理和内置互联。请先保存工作，确认有其他连接方式，再从系统托盘退出旧版，重新打开此程序。",
                    "CakeNet · 切换版本",System.Windows.MessageBoxButton.OK,System.Windows.MessageBoxImage.Information);
            }
            return;
        }
        using var liveVersion=new EventWaitHandle(true,EventResetMode.ManualReset,runningVersion);
        try
        {
            if(capture==null) ProxySettings.Recover();
            var application=new System.Windows.Application {ShutdownMode=System.Windows.ShutdownMode.OnMainWindowClose};
            var main=new Desktop(capture);
            var registration=ThreadPool.RegisterWaitForSingleObject(wake,(_,_)=>main.Dispatcher.BeginInvoke(main.ShowMain),null,-1,false);
            try { application.Run(main); }
            finally { registration.Unregister(null); }
        }
        catch(Exception e)
        {
            if(capture!=null) File.WriteAllText(Path.Combine(capture,"error.txt"),e.ToString());
            else System.Windows.MessageBox.Show("无法启动 CakeNet。\n"+e.Message,"CakeNet");
        }
        finally {lockHandle.ReleaseMutex();}
    }
}
