using Microsoft.Win32.SafeHandles;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
namespace FlowRoute;

// The process receives only framed messages on inherited anonymous pipes.
// A private job binds its lifetime to the desktop host, including abnormal exit.
internal sealed class LinkProcess : IDisposable
{
    private readonly Process process;
    private readonly SafeFileHandle group;
    private readonly Stream input,output;
    private static readonly JsonSerializerOptions Compact=new(JsonSerializerDefaults.Web);
    private const int MaxJson=4_194_304;
    internal static string Home=>Data.FileName("DirectPair");
    internal static bool Saved=>File.Exists(Path.Combine(Home,"direct.v1"));
    internal bool Alive=>!process.HasExited;
    internal int Id=>process.Id;

    internal static void PrivateArea(string path)
    {
        var dir=new DirectoryInfo(path);
        if(dir.Exists&&(dir.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException("互联目录不可用。");
        using var identity=WindowsIdentity.GetCurrent();
        var access=new DirectorySecurity();
        access.SetAccessRuleProtection(true,false);
        foreach(var sid in new[]{identity.User!,new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null)})
            access.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        if(dir.Exists)dir.SetAccessControl(access);
        else dir.Create(access);
        dir.Refresh();
        if(!dir.Exists||(dir.Attributes&FileAttributes.ReparsePoint)!=0)throw new IOException();
    }
    // The same digest determines the child name and its protected routing rule.
    private static readonly Lazy<string> ExecutableDigest=new(()=>{
        using var source=Assembly.GetExecutingAssembly().GetManifestResourceStream("FlowRoute.Link.bin")
            ??throw new IOException("找不到设备直连组件。");
        return Convert.ToHexString(SHA256.HashData(source));
    });
    internal static string FileName=>"CakeNet.Link-"+ExecutableDigest.Value[..16]+".exe";
    internal static string RuntimePath=>Path.Combine(Home,"Runtime",FileName);
    private static FileStream VerifiedFile()
    {
        Directory.CreateDirectory(Data.Folder);
        PrivateArea(Home);
        string helpers=Path.Combine(Home,"Runtime");
        PrivateArea(helpers);
        using var original=Assembly.GetExecutingAssembly().GetManifestResourceStream("FlowRoute.Link.bin")
            ??throw new IOException("找不到设备直连组件。");
        var hash=Convert.FromHexString(ExecutableDigest.Value);
        string file=RuntimePath;
        if(!File.Exists(file))
        {
            var temp=Path.Combine(helpers,Data.Id()+".new");
            try
            {
                original.Position=0;
                using(var target=File.Open(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None))original.CopyTo(target);
                File.Move(temp,file,false);
            }
            finally{if(File.Exists(temp))File.Delete(temp);}
        }
        if(File.GetAttributes(file).HasFlag(FileAttributes.ReparsePoint))throw new IOException();
        var exe=File.Open(file,FileMode.Open,FileAccess.Read,FileShare.Read);
        try
        {
            if(!CryptographicOperations.FixedTimeEquals(hash,SHA256.HashData(exe)))throw new InvalidDataException("内置互联组件校验失败。");
            return exe;
        }
        catch{exe.Dispose();throw;}
    }
    internal LinkProcess()
    {
        using var exe=VerifiedFile();
        var info=new ProcessStartInfo(exe.Name){
            UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Home,
            RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,StandardInputEncoding=new UTF8Encoding(false)};
        info.ArgumentList.Add("--private-link");
        // Do not inherit auth keys, custom coordinators, proxy settings or debug knobs.
        info.Environment.Clear();
        foreach(string key in new[]{"SystemRoot","WINDIR","TEMP","TMP","USERPROFILE","LOCALAPPDATA","APPDATA","ProgramData","ProgramFiles","COMPUTERNAME","USERNAME","USERDOMAIN"})
            if(Environment.GetEnvironmentVariable(key) is string value)info.Environment[key]=value;
        info.Environment["PATH"]=Environment.SystemDirectory;
        process=Process.Start(info)??throw new IOException();
        try
        {
            group=Engine.AttachJob(process);
            input=process.StandardInput.BaseStream;
            output=new BufferedStream(process.StandardOutput.BaseStream,16384);
            _=process.StandardError.BaseStream.CopyToAsync(Stream.Null);
        }
        catch{Abort();process.Dispose();throw;}
    }
    internal void Abort(){try{if(!process.HasExited)process.Kill();}catch{}}
    private void Write(object request)
    {
        byte[] command=JsonSerializer.SerializeToUtf8Bytes(request,Compact);
        try{
            if(command.Length>16000)throw new IOException();
            input.Write(command);input.WriteByte(10);input.Flush();
        }finally{CryptographicOperations.ZeroMemory(command);}
    }
    private byte[] Read()
    {
        using var bytes=new MemoryStream();
        while(bytes.Length<=MaxJson)
        {
            int b=output.ReadByte();
            if(b==10)
            {
                var response=bytes.ToArray();
                CryptographicOperations.ZeroMemory(bytes.GetBuffer());
                return response;
            }
            if(b<0)throw new EndOfStreamException();
            bytes.WriteByte((byte)b);
        }
        throw new IOException();
    }
    private JsonElement Response()
    {
        byte[] raw=Read();
        try
        {
            using var doc=JsonDocument.Parse(raw);
            if(!doc.RootElement.GetProperty("ok").GetBoolean())throw new LinkRefusal();
            return doc.RootElement.Clone();
        }
        finally{CryptographicOperations.ZeroMemory(raw);}
    }
    internal JsonElement Call(object request){Write(request);return Response();}
    internal MeshSnapshot Status()=>MeshSnapshot.Native(Call(new{op="status"}));
    public void Dispose()
    {
        try
        {
            if(Alive){input.Close();if(!process.WaitForExit(13500))Abort();}
        }catch{Abort();}
        group.Dispose();output.Dispose();process.Dispose();
    }
}
internal sealed class LinkRefusal:Exception;
