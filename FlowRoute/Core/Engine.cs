using Microsoft.Win32.SafeHandles;
using System.Security.Cryptography;
namespace FlowRoute;

internal sealed class RejectedEngineConfig():IOException("内核启动失败，请检查节点配置和端口。");

internal sealed class Engine : IDisposable
{
    internal const string Version="26.12.22";
    internal const string Sha256="AE822A90C80378365C4656B6606B3F226D36AA7CD4C1255C37FB8F031FCAB3EB";
    private Process? process;
    private SafeFileHandle? job;
    private int port;
    internal bool Running=>process is { HasExited:false } && ProcessMap.Owner(port)==process.Id;
    internal int Pid=>process?.Id??-1;
    internal int Port=>port;
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] private static extern SafeFileHandle CreateJobObjectW(IntPtr attr,string? name);
    [DllImport("kernel32.dll")] private static extern bool SetInformationJobObject(SafeFileHandle job,int type,byte[] data,int size);
    [DllImport("kernel32.dll")] private static extern bool AssignProcessToJobObject(SafeFileHandle job,IntPtr process);

    private static string Materialize()
    {
        string folder=Data.FileName(Path.Combine("Runtime",Version));
        Directory.CreateDirectory(folder);
        string file=Path.Combine(folder,"xray.exe");
        static bool Check(string path)
        {
            using var input=File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(input))==Sha256;
        }
        if(!File.Exists(file) || !Check(file))
        {
            using var src=typeof(Engine).Assembly.GetManifestResourceStream("FlowRoute.Xray.bin")??throw new IOException("缺少内置 Xray 资源。");
            string tmp=file+"."+Data.Id()+".tmp";
            try
            {
                using(var output=File.Open(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None)) src.CopyTo(output);
                if(!Check(tmp)) throw new InvalidDataException("Xray 文件校验失败。");
                File.Move(tmp,file,true);
            }
            finally { if(File.Exists(tmp)) File.Delete(tmp); }
        }
        return file;
    }
    internal static ProcessStartInfo Command(bool test,string? absolute=null)
    {
        var exe=absolute??Materialize();
        var psi=new ProcessStartInfo(exe)
        {
            WorkingDirectory=Path.GetDirectoryName(exe)!,UseShellExecute=false,CreateNoWindow=true,
            RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,StandardInputEncoding=new UTF8Encoding(false)
        };
        foreach(var key in new[]{"HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","XRAY_LOCATION_CONFIG","XRAY_LOCATION_ASSET","XRAY_CONF_DIR"})
            psi.Environment.Remove(key);
        psi.ArgumentList.Add("run");
        if(test) psi.ArgumentList.Add("-test");
        psi.ArgumentList.Add("-format");psi.ArgumentList.Add("json");
        psi.ArgumentList.Add("-c");psi.ArgumentList.Add("stdin:");
        return psi;
    }
    internal static async Task Deliver(Process proc,string config,CancellationToken cancel=default)
    {
        // Stdout/stderr of some core versions may include connection details. Do not store them.
        _=proc.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
        _=proc.StandardError.BaseStream.CopyToAsync(Stream.Null);
        await proc.StandardInput.WriteAsync(config.AsMemory(),cancel);
        proc.StandardInput.Close();
    }
    internal static async Task Check(byte[] chain,int port)
        => await CheckConfig(Profiles.Build(chain,port));
    internal static async Task CheckConfig(string config)
    {
        using var proc=Process.Start(Command(true))??throw new IOException("无法启动内核校验。");
        try
        {
            await Deliver(proc,config);
            await proc.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            if(proc.ExitCode!=0) throw new InvalidDataException("当前节点或规则未通过内核检查，请换个节点或检查规则。");
        }
        finally { if(!proc.HasExited) proc.Kill(); }
    }
    internal static SafeFileHandle AttachJob(Process process)
    {
        var group=CreateJobObjectW(IntPtr.Zero,null);
        byte[] limits=new byte[144];
        BitConverter.GetBytes(0x2000).CopyTo(limits,16);
        if(!group.IsInvalid && SetInformationJobObject(group,9,limits,limits.Length) && AssignProcessToJobObject(group,process.Handle))
            return group;
        group.Dispose();
        throw new IOException("无法托管内核进程。");
    }
    internal async Task Start(byte[] chain,int newPort,string? tunnelBase=null)
        => await StartConfig(Profiles.Build(chain,newPort,tunnelBase),newPort,CancellationToken.None);
    internal async Task StartConfig(string config,int newPort,CancellationToken cancel)
    {
        cancel.ThrowIfCancellationRequested();
        if(Running) return;
        Dispose();
        if(ProcessMap.Owner(newPort)>0) throw new InvalidOperationException("临时测试端口被占用，请稍后重试。");
        var command=Command(false);
        try
        {
            process=Process.Start(command)??throw new IOException("无法启动内置内核。");
            job=AttachJob(process);
            port=newPort;
            await Deliver(process,config,cancel);
            for(int n=0;n<100;n++)
            {
                if(process.HasExited) break;
                if(Running) return;
                await Task.Delay(60,cancel);
            }
            if(process.HasExited)throw new RejectedEngineConfig();
            throw new IOException("内核未能打开本地端口，请检查节点链和端口。");
        }
        catch { Dispose(); throw; }
    }
    public void Dispose()
    {
        job?.Dispose(); job=null;
        if(process!=null)
        {
            try { if(!process.WaitForExit(1200)) process.Kill(); } catch { }
            process.Dispose(); process=null;
        }
        port=0;
    }
}
