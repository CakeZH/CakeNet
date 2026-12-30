using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using FlowRoute;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;

internal static partial class Checks
{
    // Redirect every real resolver in a test plan. Keep synthetic mappings intact.
    private static void LocalTestResolvers(JsonNode root,string url="https://127.0.0.2/dns-query")
    {
        var servers=root["dns"]!["servers"]!.AsArray();
        for(int i=0;i<servers.Count;i++)
        {
            var current=servers[i]!;
            string address=current is JsonObject?current["address"]!.ToString():current.ToString();
            if(address=="fakedns")continue;
            if(address!=TunnelPlan.DnsUrl)throw new InvalidDataException("Unexpected test resolver.");
            if(current is JsonObject)current["address"]=url;
            else servers[i]=url;
        }
    }

    private static async Task SplitDnsCacheTests(TunnelPlan split,TunnelPlan strict,NetworkView view)
    {
        var dns=JsonNode.Parse(split.Build(view))!["dns"]!;
        var live=dns["servers"]![1]!;
        Assert(!dns["disableCache"]!.GetValue<bool>()&&!dns["serveStale"]!.GetValue<bool>()&&
            dns["tag"]!.ToString()=="resolver"&&dns["servers"]![0]!.ToString()==TunnelPlan.DnsUrl&&
            live["address"]!.ToString()==TunnelPlan.DnsUrl&&live["disableCache"]!.GetValue<bool>()&&
            live["skipFallback"]!.GetValue<bool>()&&live["finalQuery"]!.GetValue<bool>()&&
            live["domains"]!.AsArray().Single()!.ToString()=="full:"+ProtectedDns.ProbeHost,
            "split cache and uncached readiness share only the approved proxied DoH endpoint");
        var full=JsonNode.Parse(strict.Build(view))!["dns"]!;
        Assert(full["disableCache"]!.GetValue<bool>()&&full["servers"]!.AsArray().Count==1&&!strict.WarmDns&&
            split.WarmDns&&!(split with{Rules=[new(Data.Id(),"domain",ProtectedDns.WarmHost,"","block")]}).WarmDns,
            "strict DNS unchanged and an explicit site rule suppresses optional warmup");

        // Exercise Xray's actual HTTP/2 DNS implementation. Only the test uses
        // h2c on loopback. No root certificate, TUN or Internet is required.
        var calls=new ConcurrentQueue<(string Host,string Session)>();
        var builder=WebApplication.CreateSlimBuilder();
        builder.Configuration.Sources.Clear();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(s=>{
            // Xray retains :scheme=https on the fixture's cleartext h2c hop.
            s.AllowAlternateSchemes=true;
            s.Listen(IPAddress.Loopback,0,l=>l.Protocols=HttpProtocols.Http2);
        });
        await using var server=builder.Build();
        server.MapPost("/dns-query",async (HttpContext ctx)=>{
            if(ctx.Request.ContentLength is not (>=17 and <=4096)){ctx.Response.StatusCode=400;return;}
            var bytes=new byte[(int)ctx.Request.ContentLength.Value];
            await ctx.Request.Body.ReadExactlyAsync(bytes,ctx.RequestAborted);
            int at=12;
            var labels=new List<string>();
            while(at<bytes.Length&&bytes[at]!=0)
            {
                int size=bytes[at++];
                if(size>63||at+size>bytes.Length){ctx.Response.StatusCode=400;return;}
                labels.Add(Encoding.ASCII.GetString(bytes,at,size));at+=size;
            }
            if(at+5>bytes.Length||bytes[at]!=0||BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(at+1))!=65537)
            {ctx.Response.StatusCode=400;return;}
            string name=string.Join('.',labels);
            calls.Enqueue((name,ctx.Connection.Id));
            int count=calls.Count(c=>c.Host==name);
            if(name==ProtectedDns.ProbeHost&&count>2){ctx.Response.StatusCode=503;return;}
            if(name=="page.test")await Task.Delay(270,ctx.RequestAborted);
            byte ttl=name=="short.test"?(byte)2:(byte)120;
            byte[] reply=[bytes[0],bytes[1],129,128,0,1,0,1,0,0,0,0,..bytes[12..(at+5)],
                192,12,0,1,0,1,0,0,0,ttl,0,4,203,0,113,(byte)count];
            ctx.Response.ContentType="application/dns-message";
            await ctx.Response.Body.WriteAsync(reply,ctx.RequestAborted);
        });
        await server.StartAsync();
        var sink=new Uri(server.Urls.Single());
        if(sink.Host!="127.0.0.1")throw new InvalidDataException();
        int CountFor(string name)=>calls.Count(c=>c.Host==name);
        string FirstConnection(string name)=>calls.First(c=>c.Host==name).Session;

        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ct=limit.Token;
        async Task Run(TunnelPlan plan,bool first)
        {
            var cfg=JsonNode.Parse(plan.Build(view))!;
            int port=DualPort();
            LocalTestResolvers(cfg,$"h2c://127.0.0.1:{sink.Port}/dns-query");
            foreach(var output in cfg["outbounds"]!.AsArray())
            {
                if(output!["tag"]!.ToString()=="local"){output["protocol"]="blackhole";output.AsObject().Remove("settings");}
                if(output["tag"]!.ToString()!="proxy")continue;
                output["protocol"]="freedom";
                output["settings"]=new JsonObject{["redirect"]=$"127.0.0.1:{sink.Port}"};
            }
            cfg["inbounds"]=new JsonArray(new JsonObject{["tag"]="device",["listen"]="127.0.0.1",["port"]=port,
                ["protocol"]="dokodemo-door",["settings"]=new JsonObject{["address"]="127.0.0.2",["port"]=53,["network"]="tcp,udp"}});
            using var core=new Engine();
            await core.StartConfig(cfg.ToJsonString(),port,ct);
            var target=new IPEndPoint(IPAddress.Loopback,port);
            var stack=System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties();
            while(!stack.GetActiveUdpListeners().Contains(target))await Task.Delay(10,ct);
            async Task<byte[]> Ask(byte[] q,bool expectFailure=false)
            {
                using var udp=new UdpClient(AddressFamily.InterNetwork);
                udp.Connect(target);
                await udp.SendAsync(q,ct);
                using var wait=CancellationTokenSource.CreateLinkedTokenSource(ct);
                wait.CancelAfter(expectFailure?1200:4500);
                try
                {
                    byte[] a=(await udp.ReceiveAsync(wait.Token)).Buffer;
                    if(a.Length<12||!a.AsSpan(0,2).SequenceEqual(q.AsSpan(0,2)))throw new InvalidDataException();
                    return a;
                }
                catch(OperationCanceledException)when(expectFailure&&!ct.IsCancellationRequested){return [];}
            }
            static byte[] Request(string host)=>[..ProtectedDns.Query()[..12],
                ..host.Split('.').SelectMany(s=>new byte[]{(byte)s.Length}.Concat(Encoding.ASCII.GetBytes(s))),0,0,1,0,1];

            if(!first)
            {
                var fresh=await Ask(Request("page.test"));
                Assert(fresh[^1]==2&&CountFor("page.test")==2,
                    "new session discards the old cache and works with no selected website groups");
                return;
            }
            var warm=ProtectedDns.Query(true);
            var probe=ProtectedDns.Query();
            var startup=await Task.WhenAll(Ask(warm),Ask(probe));
            Assert(ProtectedDns.Answer(warm,startup[0])&&ProtectedDns.Answer(probe,startup[1])&&
                !ProtectedDns.Answer(probe,startup[0])&&CountFor(ProtectedDns.WarmHost)==1&&CountFor(ProtectedDns.ProbeHost)==1,
                "optional warmup and mandatory cold probe get distinct real answers");
            var timer=Stopwatch.StartNew();
            var page=await Ask(Request("page.test"));
            long initial=timer.ElapsedMilliseconds;
            timer.Restart();
            var repeat=await Ask(Request("page.test"));
            timer.Stop();
            Assert(page[^1]==1&&repeat[^1]==1&&CountFor("page.test")==1&&
                FirstConnection("page.test")==FirstConnection(ProtectedDns.WarmHost)&&
                FirstConnection("page.test")!=FirstConnection(ProtectedDns.ProbeHost),
                $"Xray reuses the warm HTTP/2 session and fresh DNS answer (loopback {initial} ms then {timer.Elapsed.TotalMilliseconds:F1} ms)");
            var synthetic=await Ask(Request("www.google.com"));
            Assert(synthetic[^4]==198&&synthetic[^3]==19&&CountFor("www.google.com")==0,
                "selected domains retain private mapping without a real query");
            var second=await Ask(ProtectedDns.Query());
            Assert(second[^1]==2&&CountFor(ProtectedDns.ProbeHost)==2,
                "successive readiness probes cannot succeed from a cached answer");
            var expired=await Ask(Request("short.test"));
            await Task.Delay(2100,ct);
            var after=await Ask(Request("short.test"));
            Assert(expired[^1]==1&&after[^1]==2&&CountFor("short.test")==2,"expired DNS records must be refreshed");
            var third=ProtectedDns.Query();
            var unavailable=await Ask(third,true);
            Assert(!ProtectedDns.Answer(third,unavailable)&&CountFor(ProtectedDns.ProbeHost)==3,
                "failed live DoH probe does not fall back to cached or synthetic data");
        }
        await Run(split,true);
        await Run(split with{Packs=[]},false);
        await server.StopAsync();
    }
}
