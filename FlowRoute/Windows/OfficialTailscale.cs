using System.Security.Cryptography.X509Certificates;
namespace FlowRoute;

// Do not take executable paths, daemon sockets, commands or command-line flags from the UI.
internal static class VerifiedPublisher
{
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustFile
    {
        public uint Size;
        public IntPtr FileName,Handle,Subject;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public IntPtr Policy,Client;
        public uint UI,Revocation,Choice;
        public IntPtr File;
        public uint StateAction;
        public IntPtr State,Url;
        public uint Flags,Context;
        public IntPtr SignatureSettings;
    }
    [DllImport("wintrust.dll",ExactSpelling=true)]private static extern int WinVerifyTrust(IntPtr window,ref Guid action,ref TrustData data);
    [DllImport("wintrust.dll",ExactSpelling=true)]private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
    [DllImport("wintrust.dll",ExactSpelling=true)]private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider,uint signer,bool counter,uint index);
    [DllImport("wintrust.dll",ExactSpelling=true)]private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer,uint index);
    internal static bool Matches(FileStream file,string publisher)
    {
        var action=new Guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee");
        var input=new TrustFile{Size=(uint)Marshal.SizeOf<TrustFile>(),FileName=Marshal.StringToCoTaskMemUni(file.Name),
            Handle=file.SafeFileHandle.DangerousGetHandle()};
        // WTD_UI_NONE, WTD_CHOICE_FILE, WTD_STATEACTION_VERIFY. No network requests for
        // certificate metadata. Consult the actual verified signer from WinTrust's state.
        var request=new TrustData{Size=(uint)Marshal.SizeOf<TrustData>(),UI=2,Choice=1,StateAction=1,
            File=Marshal.AllocHGlobal(Marshal.SizeOf<TrustFile>()),Flags=0x1000|0x2000};
        try
        {
            Marshal.StructureToPtr(input,request.File,false);
            if(WinVerifyTrust(new IntPtr(-1),ref action,ref request)!=0||request.State==IntPtr.Zero)return false;
            var provider=WTHelperProvDataFromStateData(request.State);
            if(provider==IntPtr.Zero)return false;
            var signer=WTHelperGetProvSignerFromChain(provider,0,false,0);
            if(signer==IntPtr.Zero)return false;
            var cert=WTHelperGetProvCertFromChain(signer,0);
            if(cert==IntPtr.Zero)return false;
            var context=Marshal.ReadIntPtr(cert,IntPtr.Size);
            if(context==IntPtr.Zero)return false;
            using var leaf=new X509Certificate2(context);
            return leaf.GetNameInfo(X509NameType.SimpleName,false)==publisher;
        }
        finally
        {
            if(request.State!=IntPtr.Zero){request.StateAction=2;WinVerifyTrust(new IntPtr(-1),ref action,ref request);}
            Marshal.FreeHGlobal(request.File);Marshal.FreeCoTaskMem(input.FileName);GC.KeepAlive(file);
        }
    }
}

internal static class OfficialTailscale
{
    internal static string Binary(bool tray=false)=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        "Tailscale",tray?"tailscale-ipn.exe":"tailscale.exe");
    internal static bool Valid(FileStream file)=>VerifiedPublisher.Matches(file,"Tailscale Inc.")&&
        string.Equals(FileVersionInfo.GetVersionInfo(file.Name).OriginalFilename,Path.GetFileName(file.Name),StringComparison.OrdinalIgnoreCase);
    internal static Process Start(string[] args,bool tray=false)
    {
        var path=Binary(tray);
        if(!File.Exists(path))throw new MeshFailure("missing");
        // Hold the executable open without delete or write sharing until CreateProcess returns.
        using var file=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0||
            (File.GetAttributes(Path.GetDirectoryName(path)!)&FileAttributes.ReparsePoint)!=0||!Valid(file))
            throw new MeshFailure("untrusted");
        var info=new ProcessStartInfo(path)
        {
            UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(path)!,CreateNoWindow=!tray,
            RedirectStandardInput=!tray,RedirectStandardOutput=!tray,RedirectStandardError=!tray
        };
        if(!tray)info.StandardInputEncoding=new UTF8Encoding(false);
        foreach(var key in info.Environment.Keys.Where(k=>k.StartsWith("TS_",StringComparison.OrdinalIgnoreCase)||
            k.StartsWith("TAILSCALE_",StringComparison.OrdinalIgnoreCase)||k.Equals("SSLKEYLOGFILE",StringComparison.OrdinalIgnoreCase)).ToList())
            info.Environment.Remove(key);
        foreach(string arg in args)info.ArgumentList.Add(arg);
        return Process.Start(info)??throw new MeshFailure("unavailable");
    }
}

internal sealed class MeshFailure(string code):Exception
{
    internal string Code=>code;
}

internal sealed class LocalTailscale:IMeshClient
{
    public async Task<MeshSnapshot> Read()
    {
        try
        {
            var output=await Command(["status","--json"],TimeSpan.FromSeconds(6),collect:true);
            return MeshSnapshot.Parse(output);
        }
        catch(MeshFailure e){return MeshSnapshot.Unavailable(e.Code);}
        catch{return MeshSnapshot.Unavailable("unavailable");}
    }
    public async Task Toggle(bool connect)
    {
        // No flags: resume the existing user's configuration without resetting any options.
        await Command([connect?"up":"down"],TimeSpan.FromSeconds(15));
    }
    public async Task<MeshPing> Ping(string ip)
    {
        var result=await Command(PingArguments(ip),TimeSpan.FromSeconds(12),collect:true);
        try{return MeshPing.Parse(result,ip);}
        finally{System.Security.Cryptography.CryptographicOperations.ZeroMemory(result);}
    }
    // Until-direct returns a failure exit code for a perfectly good relayed connection.
    internal static string[] PingArguments(string ip)=>["ping","--c=3","--timeout=2s","--until-direct=false",MeshSnapshot.Address(ip)];
    internal static string[] DropArguments(string ip,string name)
    {
        if(!MeshFiles.SafeName(name))throw new InvalidDataException("文件名含有不支持的字符。");
        return ["file","cp","--update-interval=0s","--name="+name,"-",MeshSnapshot.Address(ip)+":"];
    }
    public async Task Send(string ip,string name,Stream source,IProgress<long> progress,CancellationToken cancel)=>
        _=await Command(DropArguments(ip,name),Timeout.InfiniteTimeSpan,source:source,progress:progress,token:cancel);

    // Parsing and signature checks run off the UI thread. Discard errors: they can contain
    // machine names, local paths, or login URLs. Never send the process output to WebView.
    private static Task<byte[]> Command(string[] args,TimeSpan timeout,bool collect=false,Stream? source=null,
        IProgress<long>? progress=null,CancellationToken token=default)=>Task.Run(async()=>{
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(timeout);
        var cancel=limit.Token;
        cancel.ThrowIfCancellationRequested();
        using var child=OfficialTailscale.Start(args);
        using var receipt=cancel.Register(()=>{try{if(!child.HasExited)child.Kill();}catch{ }});
        using var output=new MemoryStream();
        async Task Drain()
        {
            var data=new byte[16384];
            var stream=child.StandardOutput.BaseStream;
            int n;
            try
            {
                while((n=await stream.ReadAsync(data,cancel))>0)
                {
                    if(!collect)continue;
                    if(output.Length+n>8_388_608){limit.Cancel();throw new MeshFailure("unavailable");}
                    output.Write(data,0,n);
                }
            }
            finally{System.Security.Cryptography.CryptographicOperations.ZeroMemory(data);}
        }
        try
        {
            var stdout=Drain();
            var stderr=child.StandardError.BaseStream.CopyToAsync(Stream.Null,cancel);
            var input=child.StandardInput.BaseStream;
            if(source!=null)
            {
                byte[] buffer=new byte[65536];
                long sent=0,last=0;
                try
                {
                    int size;
                    while((size=await source.ReadAsync(buffer,cancel))>0)
                    {
                        await input.WriteAsync(buffer.AsMemory(0,size),cancel);
                        sent+=size;
                        if(Environment.TickCount64-last>120){last=Environment.TickCount64;progress?.Report(sent);}
                    }
                    if(sent!=source.Length)throw new IOException();
                    progress?.Report(sent);
                }
                finally{System.Security.Cryptography.CryptographicOperations.ZeroMemory(buffer);}
            }
            child.StandardInput.Close();
            await Task.WhenAll(child.WaitForExitAsync(cancel),stdout,stderr);
            if(child.ExitCode!=0)throw new MeshFailure("unavailable");
            return output.ToArray();
        }
        finally
        {
            if(!child.HasExited)try{child.Kill();}catch{ }
            if(output.TryGetBuffer(out var bytes))System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes.AsSpan());
        }
    },token);
}
