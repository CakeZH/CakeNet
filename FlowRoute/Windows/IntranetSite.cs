using System.Diagnostics.CodeAnalysis;
namespace FlowRoute;

internal static class DirectAddress
{
    internal static bool Valid(string value)=>SshRoute.IsHost(value)||
        IPAddress.TryParse(value,out var ip)&&ip.AddressFamily==AddressFamily.InterNetwork&&ip.ToString()==value&&ProtectedDns.Allowed(value);
}
internal sealed record IntranetSite(string Scheme,string Host,int Port)
{
    internal string Origin=>Scheme+"://"+Host+(Port==(Scheme=="https"?443:80)?"":":"+Port.ToString(CultureInfo.InvariantCulture));
    internal bool Permits(string ip)=>SshRoute.IsHost(ip)&&(!SshRoute.IsHost(Host)||Host==ip);
    internal static bool Try(string raw,[NotNullWhen(true)]out IntranetSite? site)
    {
        site=null;
        if(raw.Length>300)return false;
        var m=Regex.Match(raw,@"\A(https?)://([a-zA-Z0-9.-]{3,253})(?::([1-9][0-9]{0,4}))?/?\z",RegexOptions.CultureInvariant);
        if(!m.Success)return false;
        string scheme=m.Groups[1].Value,host=m.Groups[2].Value.ToLowerInvariant();
        if(!SshRoute.IsHost(host))
        {
            string[] labels=host.Split('.');
            if(labels.Length<2||!char.IsAsciiLetter(labels[^1].FirstOrDefault())||IPAddress.TryParse(host,out _)||
                labels.Any(x=>x.Length is 0 or >63||x.StartsWith('-')||x.EndsWith('-')||x.StartsWith("xn--",StringComparison.Ordinal))||
                labels[^1] is "localhost" or "invalid" or "onion" or "arpa"||host=="ts.net"||host.EndsWith(".ts.net",StringComparison.Ordinal))return false;
        }
        int port=m.Groups[3].Success?int.Parse(m.Groups[3].Value,CultureInfo.InvariantCulture):scheme=="https"?443:80;
        if(scheme=="https"?port is not (443 or 8443 or 9443):port is not (80 or 8000 or 8080 or 8888))return false;
        site=new(scheme,host,port);
        return true;
    }
    internal static IntranetSite Parse(string raw)=>Try(raw,out var site)?site:throw new InvalidDataException(
        "请填写内网站点，例如 https://wiki.example.test。只填协议、域名或内网 IPv4 和端口，不含路径和账号。");
}
