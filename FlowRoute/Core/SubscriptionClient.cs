using System.Net.Http;
using System.Net.Http.Headers;
namespace FlowRoute;

internal sealed record PlanUsage(long? Used,long? Total,long? Expires);
internal sealed record Downloaded(ParsedNodes Parsed,PlanUsage? Usage);
internal static class SubscriptionClient
{
    public const string DefaultAgent="v2rayN/7.22.7";
    internal static bool ValidUrl(string url)=>!string.IsNullOrWhiteSpace(url)&&url.Length<=8192&&!url.Any(char.IsControl)
        && Uri.TryCreate(url,UriKind.Absolute,out var uri) && uri.Scheme=="https" && uri.UserInfo.Length==0
        && uri.Host.Length>0&&!uri.IsLoopback&&uri.Fragment.Length==0;
    internal static string CheckAgent(string agent)
    {
        agent=agent.Trim();
        if(agent=="")return DefaultAgent;
        if(agent.Length>256||agent.Any(c=>c<32||c>126))throw new InvalidDataException("User-Agent 需为单行英文字符。");
        return agent;
    }
    internal static HttpClient Create(string route,ManualProxy original,Hop provider)
    {
        var handler=new HttpClientHandler
        {
            UseCookies=false,UseDefaultCredentials=false,AllowAutoRedirect=false,
            AutomaticDecompression=DecompressionMethods.GZip|DecompressionMethods.Deflate|DecompressionMethods.Brotli,
            MaxResponseHeadersLength=32
        };
        switch(route)
        {
            case "provider":
                if(provider.Type!="http"||provider.Owner<=0||ProcessMap.Owner(provider.Port)!=provider.Owner)
                    throw new InvalidOperationException("请先启动使用 v2rayN 出口的普通分流，或更改更新方式。");
                handler.Proxy=new WebProxy("http://127.0.0.1:"+provider.Port);
                break;
            case "system":
                if(original.Enabled && original.LocalPort>0 && !original.Auto)
                    handler.Proxy=new WebProxy("http://127.0.0.1:"+original.LocalPort);
                else if(!original.Enabled&&!original.Auto)handler.UseProxy=false;
                else handler.Proxy=System.Net.WebRequest.GetSystemWebProxy();
                break;
            case "route":handler.UseProxy=false;break;
            default:throw new InvalidDataException("更新方式无效。");
        }
        return new HttpClient(handler){Timeout=TimeSpan.FromSeconds(22)};
    }
    private static PlanUsage? Usage(HttpResponseHeaders headers)
    {
        if(!headers.TryGetValues("Subscription-Userinfo",out var parts))return null;
        var counts=new Dictionary<string,long>(StringComparer.OrdinalIgnoreCase);
        foreach(string item in parts.SelectMany(str=>str.Split(';')))
        {
            var kv=item.Split('=',2,StringSplitOptions.TrimEntries);
            if(kv.Length==2&&long.TryParse(kv[1],out var n)&&n>=0&&n<long.MaxValue/2)counts[kv[0]]=n;
        }
        long? used=counts.ContainsKey("download")||counts.ContainsKey("upload")?counts.GetValueOrDefault("upload")+counts.GetValueOrDefault("download"):null;
        var total=counts.GetValueOrDefault("total");var expire=counts.GetValueOrDefault("expire");
        return new(used,total>0?total:null,expire is >0 and <253402300800?expire:null);
    }
    internal static async Task<Downloaded> Fetch(HttpClient http,NodeGroup group,CancellationToken cancel)
    {
        if(!ValidUrl(group.Url))throw new InvalidDataException("请使用可信的 HTTPS 订阅地址。");
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(25));var ct=timeout.Token;
        var uri=new Uri(group.Url);
        try
        {
            for(int attempt=0;attempt<4;attempt++)
            {
                using var request=new HttpRequestMessage(HttpMethod.Get,uri);
                request.Headers.TryAddWithoutValidation("User-Agent",CheckAgent(group.Agent));
                using var result=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,ct);
                if((int)result.StatusCode is 301 or 302 or 303 or 307 or 308 && result.Headers.Location is Uri location)
                {
                    Uri next=new(uri,location);
                    if(!ValidUrl(next.AbsoluteUri)||!string.Equals(uri.IdnHost,next.IdnHost,StringComparison.OrdinalIgnoreCase)||next.Port!=uri.Port)
                        throw new InvalidDataException("订阅跳转到了不同来源，请核对服务商提供的最终 HTTPS 地址。");
                    uri=next;continue;
                }
                if(!result.IsSuccessStatusCode)throw new InvalidDataException($"订阅服务器返回 HTTP {(int)result.StatusCode}。");
                if(result.Content.Headers.ContentLength>5_000_000)throw new InvalidDataException("订阅响应超过 5 MB。");
                using var input=await result.Content.ReadAsStreamAsync(ct);
                using var buf=new MemoryStream();var block=new byte[32768];
                while(true)
                {
                    int got=await input.ReadAsync(block,ct);
                    if(got==0)break;
                    if(buf.Length+got>5_000_000)throw new InvalidDataException("订阅响应超过 5 MB。");
                    buf.Write(block,0,got);
                }
                string raw=new UTF8Encoding(false,true).GetString(buf.ToArray());
                if(raw.TrimStart().StartsWith('<'))throw new InvalidDataException("服务商返回了网页，请确认地址与订阅状态。");
                return new(await Task.Run(()=>NodeCodec.Parse(raw),ct),Usage(result.Headers));
            }
            throw new InvalidDataException("订阅跳转次数过多。");
        }
        catch(InvalidDataException){throw;}
        catch(OperationCanceledException) when(cancel.IsCancellationRequested){throw;}
        catch(OperationCanceledException){throw new InvalidDataException("下载订阅超时，原有节点已保留。");}
        catch{throw new InvalidDataException("下载或解析失败，请检查网络、订阅地址、证书和更新方式。");}
    }
}
