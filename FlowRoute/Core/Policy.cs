namespace FlowRoute;

internal sealed record NetBlock(IPAddress Address, int Length)
{
    public string Text => $"{Address}/{Length}";
    public bool Contains(IPAddress input)
    {
        if (input.AddressFamily != Address.AddressFamily) return false;
        var left = Address.GetAddressBytes();
        var right = input.GetAddressBytes();
        int whole = Length / 8, bits = Length % 8;
        return left.AsSpan(0,whole).SequenceEqual(right.AsSpan(0,whole)) &&
            (bits == 0 || (left[whole] >> (8 - bits)) == (right[whole] >> (8 - bits)));
    }
}
internal static class Targets
{
    public static NetBlock Network(string raw)
    {
        var parts = raw.Trim().Split('/');
        if (parts.Length > 2 || !TryIp(parts[0], out var ip)) throw new InvalidDataException("请输入完整 IP 或网段，如 10.20.0.0/16。");
        var bytes = ip.GetAddressBytes();
        int len = bytes.Length*8;
        if (parts.Length == 2 && (!int.TryParse(parts[1],NumberStyles.None,CultureInfo.InvariantCulture,out len) || len < 0 || len > bytes.Length*8))
            throw new InvalidDataException("网段前缀长度不正确。");
        for (int i=0;i<bytes.Length;i++) bytes[i] &= (byte)(255 << Math.Clamp(8*i+8-len,0,8));
        return new(new IPAddress(bytes),len);
    }
    public static bool TryIp(string raw, out IPAddress ip)
    {
        ip = IPAddress.None;
        if (!IPAddress.TryParse(raw,out var addr) || raw.Contains('%') || raw.Contains('[')) return false;
        if (addr.AddressFamily == AddressFamily.InterNetwork && addr.ToString()!=raw) return false;
        ip = addr.IsIPv4MappedToIPv6 ? addr.MapToIPv4() : addr;
        return true;
    }
    public static string Domain(string raw)
    {
        raw = raw.Trim().TrimEnd('.');
        bool wildcard = raw.StartsWith("*.");
        var name = wildcard ? raw[2..] : raw;
        if (name.Length == 0 || name.Length > 253 || IPAddress.TryParse(name, out _) || name.Contains('*'))
            throw new InvalidDataException("请输入域名或 *.example.com，IP 请使用网段规则。");
        try { name = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(name).ToLowerInvariant(); }
        catch { throw new InvalidDataException("域名格式不正确，请去掉网址路径和端口。"); }
        if (name.Split('.').Any(x => x.Length is 0 or >63 || x[0]=='-' || x[^1]=='-' ||
            x.Any(c=>!char.IsAsciiLetterOrDigit(c) && c!='-')) || name.Length > 253 || IPAddress.TryParse(name,out _))
            throw new InvalidDataException("请输入完整域名，不需要 https:// 或路径。");
        return (wildcard?"*.":"")+name;
    }
    public static string Host(string raw)
    {
        if (raw.Length>320 || raw.Contains('*')) throw new InvalidDataException("目标地址无效。");
        return TryIp(raw, out var ip) ? ip.ToString() : Domain(raw);
    }
    public static string ParseQuery(string raw)
    {
        raw = raw.Trim();
        if (raw.Length==0 || raw.Length>2048) throw new InvalidDataException("请输入域名或 IP。");
        if (TryIp(raw,out var ip)) return ip.ToString();
        if (Uri.TryCreate(raw.Contains("://") ? raw : "http://"+raw,UriKind.Absolute,out var uri)
            && uri.Scheme is "http" or "https" && uri.UserInfo.Length==0) return Host(uri.IdnHost);
        throw new InvalidDataException("请输入域名或 IP。");
    }
}

internal sealed record Match(string Exit, Rule? Rule, string Reason, IPAddress? Pinned = null);
internal sealed class Policy
{
    internal readonly Config Config;
    private readonly List<Rule> domains;
    private readonly List<(NetBlock Net,Rule Rule)> networks;
    private readonly Dictionary<string,Rule> programs;
    internal bool HasNetworks => networks.Count>0;
    public Policy(Config config)
    {
        Config = config;
        var rules = config.Active.Rules.Where(x=>x.Enabled).ToArray();
        domains = rules.Where(r=>r.Kind=="domain").OrderByDescending(r=>r.Value.Length).ToList();
        networks = rules.Where(r=>r.Kind=="ip").Select(r=>(Net:Targets.Network(r.Value),Rule:r))
            .OrderByDescending(p=>p.Net.Length).ToList();
        programs = rules.Where(r=>r.Kind=="app").ToDictionary(r=>r.Value,StringComparer.OrdinalIgnoreCase);
    }
    public Match Decide(string host, string? path, IEnumerable<IPAddress>? resolved = null)
    {
        if (Targets.TryIp(host,out var literal))
        {
            foreach (var item in networks) if (item.Net.Contains(literal)) return new(item.Rule.Exit,item.Rule,"IP / 网段");
        }
        else
        {
            foreach (var r in domains)
            {
                if (r.Value.StartsWith("*.") ? host.EndsWith(r.Value[1..],StringComparison.OrdinalIgnoreCase) : host.Equals(r.Value,StringComparison.OrdinalIgnoreCase))
                    return new(r.Exit,r,"域名");
            }
            if (resolved != null)
            {
                foreach(var item in networks)
                    foreach(var ip in resolved)
                        if(item.Net.Contains(ip)) return new(item.Rule.Exit,item.Rule,"解析后匹配网段",ip);
            }
        }
        if (!string.IsNullOrEmpty(path) && programs.TryGetValue(path,out var app)) return new(app.Exit,app,"应用");
        return new(Config.Active.Fallback,null,"默认出口");
    }
}
