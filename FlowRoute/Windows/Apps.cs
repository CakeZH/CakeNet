using Microsoft.Win32;
using System.Drawing;
using System.Drawing.Imaging;

namespace FlowRoute;

internal sealed record KnownApp(string Name,string Path,string Kind,string? Icon);
internal static class Apps
{
    internal static bool Running(string name)
    {
        var processes=Process.GetProcessesByName(name);
        foreach(var p in processes) p.Dispose();
        return processes.Length>0;
    }
    internal static string ValidatePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length>512 || path.Any(char.IsControl) ||
            !Regex.IsMatch(path,@"\A[A-Za-z]:\\") || !path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase) ||
            path[2..].IndexOfAny([':', '*', '?', '"', '<','>','|','/'])>=0)
            throw new InvalidDataException("请选择本机的 .exe 应用。");
        string full=Path.GetFullPath(path);
        if (!string.Equals(full,path,StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("应用路径不规范。");
        return full;
    }
    // Xray's full-path matcher uses an ordinal comparison. Windows may
    // report C:\Windows\System32 even if an application opened WINDOWS\system32.
    // Resolve only literal components of our fixed local runtime path.
    internal static string InstalledPath(string path)
    {
        string file=ValidatePath(path);
        string current=Path.GetPathRoot(file)!.ToUpperInvariant();
        foreach(string part in file[3..].Split('\\'))
        {
            var dir=new DirectoryInfo(current);
            var entries=dir.Exists?dir.GetFileSystemInfos(part):[];
            if(entries.Length>1||entries.Length==1&&!entries[0].Name.Equals(part,StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("未能确认内置互联程序路径。");
            current=Path.Combine(current,entries.Length==1?entries[0].Name:part);
        }
        return current;
    }
    internal static string TypeOf(string path)
    {
        return Path.GetFileName(path).ToLowerInvariant() switch
        {
            "chrome.exe"=>"chrome","msedge.exe"=>"edge","code.exe" or "code - insiders.exe"=>"code",
            "brave.exe"=>"brave","vivaldi.exe"=>"vivaldi","firefox.exe"=>"firefox",_=>"other"
        };
    }
    public static string? IconFor(string path)
    {
        try
        {
            ValidatePath(path);
            if (!File.Exists(path)) return null;
            using var icon = Icon.ExtractAssociatedIcon(path);
            using var bitmap=icon?.ToBitmap();
            if(bitmap==null) return null;
            using var buffer=new MemoryStream();
            bitmap.Save(buffer,ImageFormat.Png);
            return "data:image/png;base64,"+Convert.ToBase64String(buffer.ToArray());
        }
        catch { return null; }
    }
    public static KnownApp Describe(string path,string? name=null)
    {
        ValidatePath(path);
        return new(name??Path.GetFileNameWithoutExtension(path),path,TypeOf(path),IconFor(path));
    }
    internal static List<KnownApp> Discover()
    {
        var found=new List<KnownApp>();
        string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roots=new [] {Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),local, Path.Combine(local,"Programs")};
        void Add(string name,string rel)
        {
            var exe=Path.GetFileName(rel);
            var paths=roots.Select(r=>Path.Combine(r,rel)).ToList();
            foreach (var hive in new[]{"HKEY_CURRENT_USER","HKEY_LOCAL_MACHINE"})
            {
                var key=hive+@"\Software\Microsoft\Windows\CurrentVersion\App Paths\"+exe;
                if (Registry.GetValue(key,"",null) is string s) paths.Insert(0,s.Trim('"'));
            }
            if(exe=="Code.exe")
            {
                foreach (var dir in (Environment.GetEnvironmentVariable("PATH")??"").Split(';').Where(x=>x.Contains("VS Code",StringComparison.OrdinalIgnoreCase)))
                    try { paths.Add(Path.GetFullPath(Path.Combine(dir,"..",exe))); } catch{ }
            }
            foreach (string path in paths)
            {
                try
                {
                    ValidatePath(path);
                    if(!File.Exists(path)) continue;
                    found.Add(Describe(path,name)); return;
                }
                catch { }
            }
        }
        Add("Google Chrome",@"Google\Chrome\Application\chrome.exe");
        Add("Microsoft Edge",@"Microsoft\Edge\Application\msedge.exe");
        Add("Visual Studio Code",@"Microsoft VS Code\Code.exe");
        Add("Firefox",@"Mozilla Firefox\firefox.exe");
        Add("Brave",@"BraveSoftware\Brave-Browser\Application\brave.exe");
        Add("Vivaldi",@"Vivaldi\Application\vivaldi.exe");
        Add("Git",@"Git\cmd\git.exe");
        Add("微信",@"Tencent\Weixin\Weixin.exe");
        Add("Steam",@"Steam\steam.exe");
        Add("Telegram",@"Telegram Desktop\Telegram.exe");
        return found;
    }
    internal static ProcessStartInfo StartInfo(string path,int port)
    {
        path=ValidatePath(path);
        var kind=TypeOf(path);
        string endpoint="http://127.0.0.1:"+port;
        var start=new ProcessStartInfo(path){UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(path)!};
        // Only set the environment of the child process. Never change user/system variables.
        start.Environment["HTTP_PROXY"]=endpoint;
        start.Environment["HTTPS_PROXY"]=endpoint;
        start.Environment["NO_PROXY"]="localhost,127.0.0.1,::1";
        var profile=Data.FileName(Path.Combine("Profiles",kind));
        if(kind is "chrome" or "edge" or "brave" or "vivaldi" or "code")
        {
            start.ArgumentList.Add("--user-data-dir="+profile);
            start.ArgumentList.Add("--proxy-server="+endpoint);
            start.ArgumentList.Add("--no-first-run");
            if(kind!="code") start.ArgumentList.Add("--no-default-browser-check");
            else start.ArgumentList.Add("--new-window");
        }
        return start;
    }
    internal static void Launch(string path,int port)
    {
        var psi=StartInfo(path,port);
        if(!File.Exists(path)) throw new FileNotFoundException("找不到应用，请重新选择文件。");
        if(TypeOf(path)=="firefox")
        {
            var profile=Data.FileName(Path.Combine("Profiles","firefox"));
            Directory.CreateDirectory(profile);
            File.WriteAllText(Path.Combine(profile,"user.js"),
                "user_pref(\"network.proxy.type\", 1);\r\n"+
                string.Join("",new []{"http","ssl"}.Select(s=>$"user_pref(\"network.proxy.{s}\", \"127.0.0.1\");\r\nuser_pref(\"network.proxy.{s}_port\", {port});\r\n")));
            psi.ArgumentList.Add("-no-remote"); psi.ArgumentList.Add("-profile"); psi.ArgumentList.Add(profile);
        }
        Process.Start(psi)?.Dispose();
    }
}
