using System.Text.Json.Nodes;
using System.Web;

namespace FlowRoute;

internal sealed record ConnectionEdit(string Host,int Port,string User,string Secret,bool RemoveAuth,string Sni,string Cipher);

// Only transport fields we explicitly support enter the Xray configuration.
// Subscription responses never supply raw Xray JSON or filesystem paths.
internal sealed record NodeSpec(string Protocol,string Host,int Port,string Secret,string User="",string Network="raw",
    string Security="none",string Sni="",string HeaderHost="",string Path="",string Flow="",string Cipher="",
    string Alpn="",string Fp="",string PublicKey="",string ShortId="",string Mode="",string Header="none",
    string Spider="",string Encryption="",string Authority="")
{
    internal static string CleanName(string? name,string fallback)
    {
        string s=new((name??"").Where(c=>!char.IsControl(c)&&c is not ('\u202e' or '\u202d' or '\u202b' or '\u202a')).Take(110).ToArray());
        return string.IsNullOrWhiteSpace(s)||s.Contains("://")?fallback:s.Trim();
    }
    internal NodeSpec Checked()
    {
        static string Limit(string? s,int limit=1024)
        {
            if(s==null||s.Length>limit||s.Any(char.IsControl))throw new InvalidDataException("字段为空、过长或包含无效字符。");
            return s;
        }
        foreach(var s in new[]{User,Host,Sni,HeaderHost,Flow,Cipher,Alpn,Fp,PublicKey,ShortId,Mode,Header,Network,Security,Protocol,Authority})Limit(s);
        Limit(Path,8192);Limit(Secret,4096);Limit(Spider,2048);Limit(Encryption,2048);
        string host=Targets.Host(Host.Trim().Trim('[',']'));
        if(Port is <1 or >65535 || host.Length==0)throw new InvalidDataException("节点地址或端口不正确。");
        string proto=Protocol.ToLowerInvariant(),net=Network.ToLowerInvariant(),tls=Security.ToLowerInvariant();
        if(proto=="ss")proto="shadowsocks";
        if(proto=="socks5")proto="socks";
        if(proto is not ("vmess" or "vless" or "trojan" or "shadowsocks" or "socks" or "http"))
            throw new InvalidDataException("暂不支持这种节点协议。");
        if(net is "" or "tcp")net="raw";
        if(net=="splithttp")net="xhttp";
        if(net is not ("raw" or "ws" or "grpc" or "xhttp" or "httpupgrade"))
            throw new InvalidDataException("不支持此传输方式。");
        if(tls=="")tls="none";
        if(tls is not ("none" or "tls" or "reality"))throw new InvalidDataException("加密传输类型不支持。");
        if(tls=="reality"&&string.IsNullOrWhiteSpace(PublicKey))throw new InvalidDataException("REALITY 缺少公钥。");
        if(proto is not ("http" or "socks")&&string.IsNullOrWhiteSpace(Secret))throw new InvalidDataException("请输入节点 ID 或密码。");
        if(proto is "http" or "socks" && Secret!=""&&User=="")throw new InvalidDataException("请填写用户名。");
        if(proto=="shadowsocks"&&Cipher=="")throw new InvalidDataException("缺少 Shadowsocks 加密方式。");
        if(net=="raw"&&Header is not ("none" or "" or "http"))throw new InvalidDataException("不支持此头部类型。");
        return this with {Host=host,Protocol=proto,Network=net,Security=tls,Header=Header==""?"none":Header};
    }
    internal NodeSpec WithConnection(ConnectionEdit patch)
    {
        bool supportsUser=Protocol is "socks" or "http";
        if(patch.RemoveAuth&&(!supportsUser||patch.User!=""||patch.Secret!=""))
            throw new InvalidDataException("移除认证时请留空用户名和密码。");
        string host=Targets.Host(patch.Host.Trim().Trim('[',']'));
        if(!patch.RemoveAuth&&(Host!=host||Port!=patch.Port||Sni!=patch.Sni||User!=patch.User&&patch.User!="")&&
            (Secret!=""&&patch.Secret==""||User!=""&&patch.User==""))
            throw new InvalidDataException("修改服务器、端口、SNI 或用户名时，请重新填写认证信息。");
        return (this with {
            Host=host,Port=patch.Port,Sni=Security=="none"?Sni:patch.Sni,
            Cipher=Protocol is "vmess" or "shadowsocks"?patch.Cipher:Cipher,
            User=patch.RemoveAuth?"":supportsUser&&patch.User!=""?patch.User:User,
            Secret=patch.RemoveAuth?"":patch.Secret!=""?patch.Secret:Secret
        }).Checked();
    }
    internal JsonObject Outbound(string tag)
    {
        var settings=new JsonObject{["address"]=Host,["port"]=Port};
        switch(Protocol)
        {
            case "vmess":
                settings["id"]=Secret;settings["security"]=Cipher==""?"auto":Cipher;break;
            case "vless":
                settings["id"]=Secret;settings["encryption"]=Encryption==""?"none":Encryption;
                if(Flow!="")settings["flow"]=Flow;break;
            case "trojan":settings["password"]=Secret;break;
            case "shadowsocks":settings["password"]=Secret;settings["method"]=Cipher;break;
            case "socks":case "http":
                if(User!=""){settings["user"]=User;settings["pass"]=Secret;}
                break;
            default:throw new InvalidDataException("未知代理协议。");
        }
        var stream=new JsonObject{["network"]=Network,["security"]=Security};
        if(Security=="tls"||Security=="reality")
        {
            var security=new JsonObject();
            if(Sni!="")security["serverName"]=Sni;
            if(Fp!="")security["fingerprint"]=Fp;
            if(Security=="tls")
            {
                if(Alpn!="")security["alpn"]=JsonSerializer.SerializeToNode(Alpn.Split(',',StringSplitOptions.TrimEntries|StringSplitOptions.RemoveEmptyEntries));
                stream["tlsSettings"]=security;
            }
            else
            {
                security["password"]=PublicKey;security["shortId"]=ShortId;
                if(Fp=="")security["fingerprint"]="chrome";
                if(Spider!="")security["spiderX"]=Spider;
                stream["realitySettings"]=security;
            }
        }
        if(Network is "ws" or "httpupgrade" or "xhttp")
        {
            var transport=new JsonObject{["path"]=Path==""?"/":Path};
            if(HeaderHost!="")transport["host"]=HeaderHost;
            if(Network=="xhttp"&&Mode!="")transport["mode"]=Mode;
            stream[Network+"Settings"]=transport;
        }
        if(Network=="grpc")
        {
            var grpc=new JsonObject{["serviceName"]=Path.TrimStart('/'),["multiMode"]=Mode=="multi"};
            if(Authority!="")grpc["authority"]=Authority;
            stream["grpcSettings"]=grpc;
        }
        if(Network=="raw"&&Header=="http")
        {
            var request=new JsonObject();
            if(HeaderHost!="")request["headers"]=new JsonObject{["Host"]=JsonSerializer.SerializeToNode(HeaderHost.Split(','))};
            if(Path!="")request["path"]=JsonSerializer.SerializeToNode(Path.Split(','));
            stream["rawSettings"]=new JsonObject{["header"]=new JsonObject{["type"]="http",["request"]=request}};
        }
        return new JsonObject{["tag"]=tag,["protocol"]=Protocol,["settings"]=settings,["streamSettings"]=stream};
    }
    internal string Link(string name)
    {
        string fragment="#"+Uri.EscapeDataString(name);
        string addr=Forward.Authority(Host,Port);
        static string B64(string s)=>Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+','-').Replace('/','_');
        if(Protocol=="vmess")
        {
            var item=new {v="2",ps=name,add=Host,port=Port.ToString(),id=Secret,aid="0",scy=Cipher,net=Network=="raw"?"tcp":Network,
                type=Header,host=HeaderHost,path=Path,tls=Security=="none"?"":Security,sni=Sni,alpn=Alpn,fp=Fp,mode=Mode};
            return "vmess://"+Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(item));
        }
        if(Protocol=="shadowsocks"&&Network=="raw"&&Security=="none")
            return "ss://"+B64(Cipher+":"+Secret)+"@"+addr+fragment;
        string scheme=Protocol=="shadowsocks"?"ss":Protocol;
        string auth=Protocol switch {
            "socks" or "http"=>User==""?"":Uri.EscapeDataString(User)+":"+Uri.EscapeDataString(Secret)+"@",
            "shadowsocks"=>B64(Cipher+":"+Secret)+"@",
            _=>Uri.EscapeDataString(Secret)+"@"
        };
        var query=new Dictionary<string,string>{
            ["type"]=Network=="raw"?"tcp":Network,["security"]=Security,["sni"]=Sni,["host"]=HeaderHost,
            [Network=="grpc"?"serviceName":"path"]=Path,["flow"]=Flow,["alpn"]=Alpn,["fp"]=Fp,
            ["pbk"]=PublicKey,["sid"]=ShortId,["spx"]=Spider,["mode"]=Mode,["headerType"]=Header=="none"?"":Header,
            ["encryption"]=Encryption,["authority"]=Authority
        };
        return scheme+"://"+auth+addr+"?"+string.Join("&",query.Where(kv=>kv.Value!="").Select(kv=>kv.Key+"="+Uri.EscapeDataString(kv.Value)))+fragment;
    }
}
internal sealed record Incoming(string Name,NodeSpec Spec,string SourceKey="");
internal sealed record ParsedNodes(List<Incoming> Items,int Rejected,int Duplicate);

internal static class NodeCodec
{
    // Resolve syntax and transport errors before replacing any saved records. Xray -test
    // reads from stdin and never starts the proxy or connects to a remote node.
    internal static async Task Validate(IEnumerable<Incoming> items,CancellationToken cancel=default)
    {
        foreach(var part in items.Chunk(256))
        {
            cancel.ThrowIfCancellationRequested();
            JsonArray outbounds=[];
            foreach(var entry in part)
                outbounds.Add(entry.Spec.Checked().Outbound("check"+outbounds.Count));
            var config=new JsonObject{["outbounds"]=outbounds,["log"]=new JsonObject{["loglevel"]="none"}};
            try { await Engine.CheckConfig(config.ToJsonString()); }
            catch(InvalidDataException){throw new InvalidDataException("有节点未通过内置 Xray 校验，已保留原有节点。");}
        }
        cancel.ThrowIfCancellationRequested();
    }
    private static string Decode(string input)
    {
        string s=string.Concat(input.Where(c=>!char.IsWhiteSpace(c))).Replace('-','+').Replace('_','/');
        if(s.Length%4!=0)s=s.PadRight(s.Length+4-s.Length%4,'=');
        return new UTF8Encoding(false,true).GetString(Convert.FromBase64String(s));
    }
    internal static Incoming Single(string raw)
    {
        raw=raw.Trim();
        if(raw.Length>64000||!raw.Contains("://")||raw.Any(char.IsControl))throw new InvalidDataException();
        if(raw.StartsWith("vmess://",StringComparison.OrdinalIgnoreCase)&&!raw.Contains('@'))
        {
            var obj=JsonNode.Parse(Decode(raw[8..].Split('#')[0]))!.AsObject();
            string Value(string name)=>obj[name]?.ToString()??"";
            if(Value("aid") is not ("" or "0")||Value("allowInsecure") is "1" or "true" ||Value("insecure")=="1")
                throw new InvalidDataException();
            var node=new NodeSpec("vmess",Value("add"),int.Parse(Value("port")),Value("id"),Network:Value("net"),
                Security:Value("tls"),Sni:Value("sni"),HeaderHost:Value("host"),Path:Value("path"),Cipher:Value("scy"),
                Alpn:Value("alpn"),Fp:Value("fp"),Header:Value("type"),Mode:Value("mode")).Checked();
            return new(NodeSpec.CleanName(Value("ps"),node.Host),node);
        }
        if(raw.StartsWith("ss://",StringComparison.OrdinalIgnoreCase)&&!raw.Split('#')[0].Contains('@'))
        {
            var bits=raw[5..].Split('#',2);
            var old=Decode(bits[0]);
            int i=old.LastIndexOf('@');if(i<1)throw new InvalidDataException();
            raw="ss://"+Uri.EscapeDataString(old[..i])+"@"+old[(i+1)..]+(bits.Length>1?"#"+bits[1]:"");
        }
        var uri=new Uri(raw,UriKind.Absolute);
        if(uri.Scheme=="http"||uri.Scheme=="https")throw new InvalidDataException("请在订阅页添加网址。");
        string cred=Uri.UnescapeDataString(uri.UserInfo);
        string user="",cipher="";
        if(uri.Scheme is "ss" or "socks" or "socks5" && cred.Length>0)
        {
            if(!cred.Contains(':'))cred=Decode(cred);
            var parts=cred.Split(':',2);if(parts.Length!=2)throw new InvalidDataException();
            if(uri.Scheme=="ss")cipher=parts[0];else user=parts[0];
            cred=parts[1];
        }
        if(uri.AbsolutePath is not ("" or "/"))throw new InvalidDataException();
        var q=HttpUtility.ParseQueryString(uri.Query.Replace("+","%2B"));
        string V(string k,string fallback="")=>q[k]??fallback;
        if(V("plugin")!=""||V("extra")!=""&&V("extra")!="{}"||V("allowInsecure") is "1" or "true"||V("insecure") is "1" or "true"||
            V("ech")!=""||V("pqv")!=""||V("pcs")!="")throw new InvalidDataException();
        string network=V("type","raw");
        if(uri.Scheme=="vmess")cipher=V("encryption","auto");
        var spec=new NodeSpec(uri.Scheme,uri.IdnHost,uri.Port,cred,user,network,V("security",uri.Scheme=="trojan"?"tls":"none"),V("sni"),
            V("host"),network=="grpc"?V("serviceName",V("path")):V("path"),V("flow"),cipher,V("alpn"),V("fp"),V("pbk"),V("sid"),V("mode"),
            V("headerType","none"),V("spx"),uri.Scheme=="vless"?V("encryption","none"):"",V("authority")).Checked();
        return new(NodeSpec.CleanName(Uri.UnescapeDataString(uri.Fragment.TrimStart('#')),spec.Host),spec);
    }
    internal static ParsedNodes Parse(string text)
    {
        text=text.Trim().TrimStart('\uFEFF');
        if(text.Length>5_000_000)throw new InvalidDataException("导入内容太大。");
        if(!text.Contains("://"))
        {
            try {text=Decode(text).TrimStart('\uFEFF');}
            catch {throw new InvalidDataException("未识别的订阅内容。请使用分享链接列表或 Base64 格式。");}
        }
        var nodes=new List<Incoming>();
        var unique=new HashSet<NodeSpec>();
        int rejected=0,duplicates=0;
        using var reader=new StringReader(text);
        while(reader.ReadLine() is string line)
        {
            line=line.Trim();
            if(line==""||line.StartsWith('#'))continue;
            if(nodes.Count+rejected+duplicates>=5000)throw new InvalidDataException("单次最多处理 5000 条记录。");
            try
            {
                var entry=Single(line);
                if(unique.Add(entry.Spec))nodes.Add(entry);else duplicates++;
            }
            catch {rejected++;}
        }
        if(nodes.Count==0)throw new InvalidDataException("没有可用的分享链接。请检查格式、订阅状态或 User-Agent，原节点已保留。");
        return new(nodes,rejected,duplicates);
    }
}
