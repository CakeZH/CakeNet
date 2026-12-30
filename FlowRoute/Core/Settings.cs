namespace FlowRoute;

internal static class Data
{
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    // Reuse an existing account's encrypted library in place. A new install uses CakeNet.
    internal static string StorageAt(string local)
    {
        var legacy=Path.Combine(local,"FlowRoute");
        return new[]{"library.v2","rules.json","providers-v2.json","providers.json","proxy-session.json"}.Any(f=>File.Exists(Path.Combine(legacy,f)))
            ?legacy:Path.Combine(local,"CakeNet");
    }
    internal static string Folder = StorageAt(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
    internal static string FileName(string name) => Path.Combine(Folder, name);
    internal static void Write<T>(string file, T value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        string tmp = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(stream, value, Json);
                stream.Flush(true);
            }
            File.Move(tmp, file, true);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }
    internal static T Read<T>(string file)
    {
        if (new FileInfo(file).Length > 2_000_000) throw new InvalidDataException("文件过大。");
        return JsonSerializer.Deserialize<T>(File.ReadAllBytes(file), Json) ?? throw new InvalidDataException("配置为空。");
    }
    internal static string Id() => Guid.NewGuid().ToString("N");
}

internal sealed record Rule(string Id, string Kind, string Value, string Label, string Exit, bool Enabled = true);
// Stored separately: switching scope never turns legacy browser-wide proxy
// rules into split rules, or legacy "system" exits into direct exceptions.
internal sealed record SplitProfile(bool Enabled,string[] Groups,List<Rule> Rules,bool LocalLink=false);
internal sealed record Scene(string Id,string Name,string Fallback,List<Rule> Rules,string Client="",SplitProfile? Split=null)
{
    [System.Text.Json.Serialization.JsonIgnore]
    internal bool Selective=>Split?.Enabled==true;
    [System.Text.Json.Serialization.JsonIgnore]
    internal List<Rule> CurrentRules=>Selective?Split!.Rules:Rules;
}
internal sealed record LocalProxy(string Id, string Name, int Port, string Protocol);
internal sealed record Config(string Current, List<Scene> Scenes, List<LocalProxy> Proxies, int V2Port = 10808,
    int Port = 17891, bool Log = false, bool ResolveNames = false, bool InterfaceDns = false,
    bool MinimizeOnClose = true, int Version = 1)
{
    [System.Text.Json.Serialization.JsonIgnore]
    internal Scene Active => Scenes.First(s => s.Id == Current);

    internal static Config Initial(IReadOnlyList<KnownApp> apps, int v2port)
    {
        var everyday = new Scene(Data.Id(), "日常使用", "v2ray", []);
        return new(everyday.Id, [everyday], [], v2port);
    }
    internal Config Validate()
    {
        if (Version != 1 || Scenes is null || Scenes.Count is < 1 or > 40 || !Scenes.Any(s => s.Id == Current) ||
            Proxies is null || Proxies.Count > 24) throw new InvalidDataException("场景设置不完整。");
        var ids = new HashSet<string>();
        void CheckId(string s)
        {
            if (s is null || !Regex.IsMatch(s, @"\A[a-zA-Z0-9_-]{1,64}\z") || !ids.Add(s))
                throw new InvalidDataException("记录编号重复或无效。");
        }
        static string Name(string s)
        {
            if (string.IsNullOrWhiteSpace(s) || s.Length > 90 || s.Any(char.IsControl)) throw new InvalidDataException("请输入有效名称。");
            return s.Trim();
        }
        var ports = new HashSet<int>();
        void CheckPort(int p)
        {
            if (p is < 1 or > 65535 || !ports.Add(p)) throw new InvalidDataException("端口必须在 1–65535 之间且互不重复。");
        }
        CheckPort(Port);
        CheckPort(V2Port);
        if (Port < 1024) throw new InvalidDataException("本地监听端口请使用 1024 以上的数值。");
        foreach (var proxy in Proxies)
        {
            CheckId(proxy.Id); Name(proxy.Name); CheckPort(proxy.Port);
            if (proxy.Protocol is not ("http" or "socks5")) throw new InvalidDataException("未知的代理类型。");
        }
        void CheckExit(string exit)
        {
            if (exit is "system" or "route" or "v2ray" or "block") return;
            if (exit.StartsWith("nic:") && Guid.TryParse(exit[4..],out _)) return;
            if (Proxies.Any(p => "local:" + p.Id == exit)) return;
            throw new InvalidDataException("该出口仍在使用或已不存在，请先调整规则。");
        }
        if (Scenes.Select(s => s.Name.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).Count() != Scenes.Count)
            throw new InvalidDataException("已有同名场景。");
        List<Rule> ValidateRules(List<Rule> list,bool split)
        {
            if(list is null||list.Count>500)throw new InvalidDataException("每组最多支持 500 条自定义规则。");
            var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var rules = new List<Rule>();
            foreach (var r in list)
            {
                if(r is null || r.Value==null)throw new InvalidDataException("缺少规则内容。");
                CheckId(r.Id);
                if(split)
                {
                    if(r.Exit is not ("v2ray" or "direct" or "block"))throw new InvalidDataException("请选择代理、本地或阻止。");
                }
                else CheckExit(r.Exit);
                string value = r.Kind switch
                {
                    "app" => Apps.ValidatePath(r.Value),
                    "domain" => Targets.Domain(r.Value),
                    "ip" => Targets.Network(r.Value).Text,
                    _ => throw new InvalidDataException("未知规则类型。")
                };
                if (!keys.Add(r.Kind + ":" + value)) throw new InvalidDataException($"「{value}」已有规则，请直接编辑原规则。");
                rules.Add(r with { Value = value, Label = r.Kind == "app" ? Name(r.Label) : (string.IsNullOrEmpty(r.Label) ? "" : Name(r.Label)) });
            }
            return rules;
        }
        var scenes = new List<Scene>();
        foreach (var s in Scenes)
        {
            CheckId(s.Id);CheckExit(s.Fallback);
            if(!string.IsNullOrEmpty(s.Client))Apps.ValidatePath(s.Client);
            var split=s.Split;
            if(split!=null)
            {
                SplitCatalog.Check(split.Groups);
                split=split with { Rules=ValidateRules(split.Rules,true) };
            }
            scenes.Add(s with {Name=Name(s.Name),Rules=ValidateRules(s.Rules,false),Split=split});
        }
        return this with { Scenes = scenes };
    }
}
internal sealed class ConfigStore
{
    private static string FilePath => Data.FileName("rules.json");
    private static string Backup => Data.FileName("previous.json");
    public string? Warning { get; private set; }
    public Config Load(IReadOnlyList<KnownApp> apps, int v2port)
    {
        if (File.Exists(FilePath))
        {
            try { return Data.Read<Config>(FilePath).Validate(); }
            catch
            {
                File.Copy(FilePath, Data.FileName($"invalid-{Data.Id()}.json"));
                try
                {
                    var backup = Data.Read<Config>(Backup).Validate();
                    Warning = "配置文件无法读取，已保留原文件并恢复上一次保存的配置。";
                    Data.Write(FilePath, backup);
                    return backup;
                }
                catch { Warning = "配置文件无法读取，原文件已保留。当前载入初始场景。"; }
            }
        }
        var config = Config.Initial(apps,v2port).Validate();
        Data.Write(FilePath,config);
        return config;
    }
    public void Save(Config next, Config prior)
    {
        Data.Write(Backup, prior);
        Data.Write(FilePath,next);
    }
}
