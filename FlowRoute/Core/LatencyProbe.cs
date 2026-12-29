using System.Net.Http;
using System.Text.Json.Nodes;
using System.Security.Cryptography;

namespace FlowRoute;

// A separate, short-lived Xray instance serves up to one group at a time. Each
// loopback listener has a distinct routing rule and a unique set of outbound tags.
internal sealed class LatencyProbe
{
    internal const int GroupSize=24;
    internal const int Parallelism=6;
    private readonly Uri endpoint;
    private readonly TimeSpan timeout;
    private readonly Func<Hop,HttpClient> open;
    internal LatencyProbe():this(new Uri("https://www.microsoft.com/"),TimeSpan.FromSeconds(8),
        hop=>SubscriptionClient.Create("provider",new(false,"","",false,false),hop)){}
    internal LatencyProbe(Uri destination,TimeSpan limit,Func<Hop,HttpClient> client)
        {endpoint=destination;timeout=limit;open=client;}

    private static JsonArray Outbounds(ProbeTarget entry)
    {
        if(entry.Path!=null)return entry.Path.Outbounds();
        var bytes=Profiles.Decrypt(entry.Id);
        try{return JsonNode.Parse(bytes)!.AsArray();}
        finally{CryptographicOperations.ZeroMemory(bytes);}
    }
    internal string Build(ProbeTarget[] batch,int[] ports)
    {
        if(batch.Length==0||batch.Length!=ports.Length||batch.Length>GroupSize)throw new InvalidDataException();
        JsonArray inputs=[],rules=[],outputs=[new JsonObject{["tag"]="reject",["protocol"]="blackhole"}];
        for(int i=0;i<batch.Length;i++)
        {
            string inbound="test-in-"+i,prefix="test-out-"+i+"-";
            inputs.Add(new JsonObject{
                ["tag"]=inbound,["listen"]="127.0.0.1",["port"]=ports[i],["protocol"]="http",
                ["settings"]=new JsonObject{["allowTransparent"]=false}
            });
            rules.Add(new JsonObject{
                ["inboundTag"]=new JsonArray(inbound),["network"]="tcp",
                ["domain"]=new JsonArray("full:"+endpoint.IdnHost),["port"]=endpoint.Port.ToString(CultureInfo.InvariantCulture),
                ["outboundTag"]=prefix+"0"
            });
            var hops=Outbounds(batch[i]);
            if(hops.Count==0)throw new InvalidDataException();
            for(int k=0;k<hops.Count;k++)
            {
                var hop=hops[k]!.DeepClone().AsObject();
                hop["tag"]=prefix+k;
                var options=hop["streamSettings"]?["sockopt"];
                var proxy=hop["proxySettings"];
                bool dial=!string.IsNullOrEmpty(options?["dialerProxy"]?.ToString());
                bool via=!string.IsNullOrEmpty(proxy?["tag"]?.ToString());
                if((dial||via)!=(k+1<hops.Count))throw new InvalidDataException();
                if(dial)options!["dialerProxy"]=prefix+(k+1);
                if(via)proxy!["tag"]=prefix+(k+1);
                outputs.Add(hop);
            }
        }
        return new JsonObject{
            ["log"]=new JsonObject{["loglevel"]="none",["access"]="none",["error"]="none"},
            ["inbounds"]=inputs,["outbounds"]=outputs,
            ["routing"]=new JsonObject{["domainStrategy"]="AsIs",["rules"]=rules}
        }.ToJsonString();
    }

    // Hold every allocation until we have the full set, so Windows cannot hand
    // the same ephemeral port to two listeners within this batch.
    private static int[] Ports(int count)
    {
        var reserved=new List<TcpListener>();
        try
        {
            for(int i=0;i<count;i++)
            {
                var listener=new TcpListener(IPAddress.Loopback,0);
                reserved.Add(listener);listener.Start();
            }
            return reserved.Select(l=>((IPEndPoint)l.LocalEndpoint).Port).ToArray();
        }
        finally{foreach(var item in reserved)item.Dispose();}
    }
    private async Task<Reading> Measure(ProbeTarget entry,int port,int pid,CancellationToken cancel)
    {
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(cancel);
        limit.CancelAfter(timeout);
        try
        {
            using var client=open(new Hop("http",port,Owner:pid));
            using var request=new HttpRequestMessage(HttpMethod.Head,endpoint);
            long start=Stopwatch.GetTimestamp();
            using var response=await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,limit.Token);
            cancel.ThrowIfCancellationRequested();
            int ms=Math.Max(1,(int)Math.Round(Stopwatch.GetElapsedTime(start).TotalMilliseconds));
            return (int)response.StatusCode is >=200 and <400
                ?new(entry.Id,entry.Version,ms,"ok"):new(entry.Id,entry.Version,null,"http");
        }
        catch(OperationCanceledException) when(cancel.IsCancellationRequested){throw;}
        catch(OperationCanceledException){return new(entry.Id,entry.Version,null,"timeout");}
        catch{return new(entry.Id,entry.Version,null,"failed");}
    }

    internal async Task Run(ProbeTarget[] entries,Action<string> begin,Action<Reading> end,CancellationToken cancel)
    {
        foreach(var batch in entries.Chunk(GroupSize))
        {
            cancel.ThrowIfCancellationRequested();
            await TestGroup(batch,begin,end,cancel);
        }
    }
    private async Task TestGroup(ProbeTarget[] batch,Action<string> begin,Action<Reading> end,CancellationToken cancel)
    {
        cancel.ThrowIfCancellationRequested();
        using var engine=new Engine();
        int[] ports=Ports(batch.Length);
        bool configReady=false;
        try
        {
            var config=Build(batch,ports);
            configReady=true;
            using var startup=CancellationTokenSource.CreateLinkedTokenSource(cancel);
            startup.CancelAfter(TimeSpan.FromSeconds(6));
            await engine.StartConfig(config,ports[0],startup.Token);
            for(int tries=0;tries<20&&!ports.All(p=>ProcessMap.Owner(p)==engine.Pid);tries++)
                await Task.Delay(25,startup.Token);
            if(ports.Any(p=>ProcessMap.Owner(p)!=engine.Pid))throw new IOException();
        }
        catch(Exception ex) when(!cancel.IsCancellationRequested&&(!configReady||ex is RejectedEngineConfig))
        {
            // One damaged saved JSON or rejected dialer must not consume its neighbors.
            engine.Dispose();
            if(batch.Length==1){end(new(batch[0].Id,batch[0].Version,null,"config"));return;}
            int middle=batch.Length/2;
            await TestGroup(batch[..middle],begin,end,cancel);
            await TestGroup(batch[middle..],begin,end,cancel);
            return;
        }
        await Parallel.ForEachAsync(Enumerable.Range(0,batch.Length),
            new ParallelOptions{MaxDegreeOfParallelism=Parallelism,CancellationToken=cancel},
            async (idx,token)=>{
                token.ThrowIfCancellationRequested();
                begin(batch[idx].Id);
                var result=await Measure(batch[idx],ports[idx],engine.Pid,token);
                token.ThrowIfCancellationRequested();
                end(result);
            });
    }
}
