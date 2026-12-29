using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Reflection;

namespace FlowRoute;

internal sealed record NodeInfo(string Id,string Name,string Chain);
internal sealed record EnginePrefs(string Mode,string Source,string FilePath,int InternalPort,List<NodeInfo> Nodes)
{
    internal static string File => Data.FileName("providers-v2.json");
    internal static EnginePrefs Load()
    {
        string path=System.IO.File.Exists(File)?File:Data.FileName("providers.json");
        if(System.IO.File.Exists(path))
        {
            var saved=Data.Read<EnginePrefs>(path);
            if(saved.Mode is not ("auto" or "internal" or "external") || saved.Nodes.Any(n=>!Guid.TryParseExact(n.Id,"N",out _)))
                throw new InvalidDataException("内核偏好无效。");
            return saved;
        }
        return new("auto","current",Profiles.FindV2Config(),17892,[]);
    }
    internal void Save() => Data.Write(File,this);
    internal byte[] ReadSource()
    {
        if(Source=="current")
        {
            if(!System.IO.File.Exists(FilePath)) throw new InvalidOperationException("未找到 v2rayN 当前配置，请直接在节点页选用已导入的节点。");
            return Profiles.ReadChain(FilePath);
        }
        if(!Nodes.Any(n=>n.Id==Source)) throw new InvalidDataException("请选择有效节点。");
        return Profiles.Decrypt(Source);
    }
}
internal static class Profiles
{
    internal static string FindV2Config()
    {
        var candidates=new List<string>();
        // Only inspect shortcuts named after the product. Never enumerate browser or VPN histories.
        foreach(var spec in new[]{Environment.SpecialFolder.DesktopDirectory,Environment.SpecialFolder.CommonDesktopDirectory,
            Environment.SpecialFolder.StartMenu,Environment.SpecialFolder.CommonStartMenu})
        {
            try
            {
                string dir=Environment.GetFolderPath(spec);
                foreach(var lnk in Directory.EnumerateFiles(dir,"*v2ray*.lnk",new EnumerationOptions{
                    RecurseSubdirectories=spec is Environment.SpecialFolder.StartMenu or Environment.SpecialFolder.CommonStartMenu,
                    IgnoreInaccessible=true,MaxRecursionDepth=4}).Take(8))
                {
                    var shellType=Type.GetTypeFromProgID("WScript.Shell");
                    if(shellType==null) continue;
                    dynamic shell=Activator.CreateInstance(shellType)!;
                    dynamic link=shell.CreateShortcut(lnk);
                    string path=link.TargetPath;
                    if(Path.GetFileName(path).Equals("v2rayN.exe",StringComparison.OrdinalIgnoreCase)) candidates.Add(Path.GetDirectoryName(path)!);
                    Marshal.FinalReleaseComObject(link);
                    Marshal.FinalReleaseComObject(shell);
                }
            }
            catch { }
        }
        foreach(var dir in new[]{Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)})
        {
            candidates.Add(Path.Combine(dir,"v2rayN")); candidates.Add(Path.Combine(dir,"Programs","v2rayN"));
        }
        foreach(var drive in DriveInfo.GetDrives().Where(x=>x.DriveType==DriveType.Fixed))
        {
            candidates.Add(Path.Combine(drive.Name,@"v2rayN-windows-64\v2rayN-windows-64"));
            candidates.Add(Path.Combine(drive.Name,@"v2rayN-windows-64"));
            candidates.Add(Path.Combine(drive.Name,"v2rayN"));
        }
        return candidates.Where(d=>Regex.IsMatch(d,@"^[A-Za-z]:\\")).Select(d=>Path.Combine(d,"binConfigs","config.json")).FirstOrDefault(System.IO.File.Exists)??"";
    }
    internal static byte[] ReadChain(string file)
    {
        if(!Regex.IsMatch(file,@"^[A-Za-z]:\\")||!file.EndsWith(".json",StringComparison.OrdinalIgnoreCase)||new FileInfo(file).Length>8_000_000)
            throw new InvalidDataException("请选择本机的 Xray 客户端 JSON，最大 8 MB。");
        try { return Extract(File.ReadAllText(file)); }
        catch { throw new InvalidDataException("无法解析 Xray 出站链。请使用含 proxy 出站的完整客户端 JSON，或改用外部代理模式。"); }
    }
    internal static byte[] Extract(string json)
    {
        var root=JsonNode.Parse(json,documentOptions:new(){AllowTrailingCommas=true,CommentHandling=JsonCommentHandling.Skip})!.AsObject();
        var list=root["outbounds"]?.AsArray() ?? throw new InvalidDataException();
        var cursor=list.FirstOrDefault(n=>n?["tag"]?.GetValue<string>()=="proxy")??
            (list.Count==1 ? list[0] : null) ?? throw new InvalidDataException();
        var chain=new JsonArray();
        var seen=new HashSet<JsonNode>(ReferenceEqualityComparer.Instance);
        while(cursor!=null)
        {
            if(!seen.Add(cursor)||seen.Count>12) throw new InvalidDataException();
            string? protocol=cursor["protocol"]?.GetValue<string>();
            if(protocol is not ("vless" or "vmess" or "socks" or "http" or "shadowsocks" or "trojan" or "hysteria" or "hysteria2" or "wireguard"))
                throw new InvalidDataException();
            // Do not inherit log paths, listeners, management APIs, TUN, DNS interception or default routes.
            if(cursor["settings"]?["kernelMode"]?.GetValue<bool>()==true || cursor["streamSettings"]?["network"]?.GetValue<string>()=="domainsocket")
                throw new InvalidDataException();
            var clone=cursor.DeepClone();
            // Pre-26.12 Xray clients emitted a one-element servers/vnext + users hierarchy.
            // Never silently drop additional servers or accounts.
            if(clone["settings"] is JsonObject settings && (settings["servers"]??settings["vnext"]) is JsonArray legacy)
            {
                if(legacy.Count!=1 || legacy[0] is not JsonObject server) throw new InvalidDataException();
                var flat=new JsonObject();
                foreach(var pair in settings.Where(x=>x.Key is not ("servers" or "vnext"))) flat[pair.Key]=pair.Value?.DeepClone();
                foreach(var pair in server.Where(x=>x.Key!="users")) flat[pair.Key]=pair.Value?.DeepClone();
                if(server["users"] is JsonArray users && users.Count>0)
                {
                    if(users.Count!=1 || users[0] is not JsonObject user) throw new InvalidDataException();
                    foreach(var pair in user) flat[pair.Key]=pair.Value?.DeepClone();
                }
                clone["settings"]=flat;
            }
            if(protocol=="wireguard") clone["settings"]!["kernelMode"]=false;
            chain.Add(clone);
            var next=cursor["streamSettings"]?["sockopt"]?["dialerProxy"]?.GetValue<string>();
            if(string.IsNullOrEmpty(next)) next=cursor["proxySettings"]?["tag"]?.GetValue<string>();
            if(string.IsNullOrEmpty(next)) break;
            cursor=list.Single(n=>n?["tag"]?.GetValue<string>()==next) ?? throw new InvalidDataException();
        }
        return JsonSerializer.SerializeToUtf8Bytes(chain);
    }
    internal static string Summary(byte[] chain) => string.Join(" → ",JsonNode.Parse(chain)!.AsArray()
        .Reverse().Select(n=>n!["protocol"]!.GetValue<string>().ToUpperInvariant()));
    internal static string Build(byte[] chain,int port,string? tunnelBase=null)
    {
        var nodes=JsonNode.Parse(chain)!.AsArray();
        if(tunnelBase!=null)
        {
            var last=nodes[^1]!;
            var stream=last["streamSettings"]??=new JsonObject();
            var opts=stream["sockopt"]??=new JsonObject();
            if(opts["interface"]!=null && opts["interface"]!.ToString()!=tunnelBase)
                throw new InvalidDataException("节点已指定其他接口，不适合当前 TUN 出口。");
            opts["interface"]=tunnelBase;
        }
        var root=new JsonObject
        {
            ["log"]=new JsonObject{["loglevel"]="none",["access"]="none",["error"]="none"},
            ["inbounds"]=new JsonArray(new JsonObject
            {
                ["listen"]="127.0.0.1",["port"]=port,["protocol"]=tunnelBase!=null?"mixed":"http",["tag"]="flow",
                ["settings"]=new JsonObject{["allowTransparent"]=false,["udp"]=tunnelBase!=null}
            }),
            ["outbounds"]=nodes
        };
        return root.ToJsonString();
    }
    private static string Stored(string id) => Guid.TryParseExact(id,"N",out _)
        ? Data.FileName("node-"+id+".bin") : throw new InvalidDataException("节点编号无效。");
    internal static void Encrypt(string id,byte[] chain)
    {
        Directory.CreateDirectory(Data.Folder);
        using var stream=new FileStream(Stored(id),FileMode.CreateNew,FileAccess.Write,FileShare.None);
        stream.Write(ProtectedData.Protect(chain,null,DataProtectionScope.CurrentUser));
        stream.Flush(true);
    }
    internal static byte[] Decrypt(string id)
    {
        try { return ProtectedData.Unprotect(File.ReadAllBytes(Stored(id)),null,DataProtectionScope.CurrentUser); }
        catch { throw new IOException("当前 Windows 用户无法读取该节点，请重新导入。"); }
    }
    internal static void Forget(string id)=>File.Delete(Stored(id));
}
