namespace FlowRoute;

// A group never contains runnable configuration. Only these built-in IDs can
// cross the elevation boundary. Names and domain data come from this binary.
internal sealed record SplitGroup(string Id,string Title,string Detail,string Icon,bool Recommended,string[] Programs,string[] Domains);

internal static class SplitCatalog
{
    private static readonly Dictionary<string,string[]> Sites=ReadSites();
    private static Dictionary<string,string[]> ReadSites()
    {
        using var file=typeof(SplitCatalog).Assembly.GetManifestResourceStream("FlowRoute.SiteLists")
            ??throw new InvalidDataException("缺少内置网站清单。");
        using var reader=new StreamReader(file,Encoding.UTF8);
        var lists=new Dictionary<string,List<string>>(StringComparer.Ordinal);
        List<string>? current=null;
        while(reader.ReadLine() is string row)
        {
            if(row.Length==0)continue;
            if(row[0]=='['&&row[^1]==']')
            {
                lists.Add(row[1..^1],current=[]);
                continue;
            }
            var host=row.StartsWith("full:",StringComparison.Ordinal)?row[5..]:row;
            if(current==null||!host.Contains('.')||host.Contains('*')||Targets.Domain(host)!=host||current.Count>=1500)
                throw new InvalidDataException("网站清单格式无效。");
            current.Add(row);
        }
        return lists.ToDictionary(p=>p.Key,p=>p.Value.Distinct(StringComparer.Ordinal).ToArray(),StringComparer.Ordinal);
    }

    // The Windows matcher in the pinned Xray checks case-sensitive process
    // basenames (without .exe). A stable basename survives app updates,
    // including the Orca desktop application's versioned daemon profile.
    private static SplitGroup Group(string id,string title,string detail,string icon,bool on,params string[] programs)
        =>new(id,title,detail,icon,on,programs,Sites.GetValueOrDefault(id)??[]);
    internal static readonly SplitGroup[] Groups=[
        Group("orca","Orca 与内置 AI","含后台服务和 Codex","app-window",true,
            "Orca","Codex","codex-code-mode-host","codex-x86_64-pc-windows-msvc"),
        Group("editors","其他编辑器与 Git","VS Code、Cursor、Git 等","git-branch",false,
            "Code","Code - Insiders","Cursor","Windsurf","Git","git-remote-http","git-remote-https",
            "git-lfs","git-credential-manager","gh","GitHubDesktop","devenv","idea64","pycharm64","webstorm64",
            "rider64","goland64","zed","Antigravity","Trae"),
        Group("assist","其他 AI 助手","Claude Code、Copilot 等","layers",false,
            "Claude","claude-code","opencode","cursor-agent","copilot","copilot-language-server","gemini"),
        Group("tools","脚本与命令行","Node、Python、终端等","terminal",false,
            "node","python","python3","pythonw","py","uv","go","cargo","dotnet","java","javaw","ruby",
            "pwsh","powershell","ssh","curl","wget","bun","deno"),
        Group("google","Google 系列","搜索、Gmail、云端硬盘、Gemini","globe",true),
        Group("youtube","YouTube","视频、音乐、图片与短链接","circle-play",true),
        Group("openai","ChatGPT 与 OpenAI","网页、API、登录和文件","sparkles",true),
        Group("source","代码托管","GitHub、GitLab、Copilot","git-fork",false),
        Group("ai","其他 AI 网站","Claude、Cursor、Hugging Face","brain-circuit",false),
        Group("packages","开发依赖","npm、PyPI、Docker、NuGet 等","package",false)
    ];
    internal static string[] Recommended=>Groups.Where(g=>g.Recommended).Select(g=>g.Id).ToArray();
    internal static void Check(string[] ids)
    {
        if(ids==null||ids.Length>Groups.Length||ids.Distinct(StringComparer.Ordinal).Count()!=ids.Length||
           ids.Any(id=>!Groups.Any(g=>g.Id==id)))throw new InvalidDataException("请从内置分流预设中选择。");
    }
    internal static string[] Variants(IEnumerable<string> names)=>names.SelectMany(n=>new[]{n,n.ToLowerInvariant(),n.ToUpperInvariant()})
        .Distinct(StringComparer.Ordinal).ToArray();
    internal static string[] CorePrograms=>["CakeNet",Path.GetFileNameWithoutExtension(LinkProcess.FileName),"tailscaled","tailscale"];
}
