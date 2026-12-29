using FlowRoute;
using System.Net;
using System.Net.Sockets;
using System.Text;
internal static partial class Checks
{
    static void Invalid(Action action,string label)
    {
        try { action(); } catch(InvalidDataException){Assert(true,label);return;}
        throw new Exception(label);
    }
    static void PolicyCases(Config initial)
    {
        var app=Environment.ProcessPath!;
        var scene=new Scene(Data.Id(),"test","system",[
            new(Data.Id(),"app",app,"Test","route"),
            new(Data.Id(),"domain","*.example.com","","v2ray"),
            new(Data.Id(),"domain","*.dev.example.com","","route"),
            new(Data.Id(),"domain","WWW.Dev.Example.COM.","","block"),
            new(Data.Id(),"ip","10.0.0.0/8","","route"),
            new(Data.Id(),"ip","10.1.2.3/16","","block"),
            new(Data.Id(),"ip","2001:db8:1234:fc00::1/54","","block"),
            new(Data.Id(),"domain","skip.com","","block",false)
        ]);
        var config=(initial with {Current=scene.Id,Scenes=[scene]}).Validate();
        var policy=new Policy(config);
        Assert(policy.Decide("www.dev.example.com",app).Exit=="block","exact domain before wildcard and app");
        Assert(policy.Decide("x.dev.example.com",app).Exit=="route","longest suffix");
        Assert(policy.Decide("s.example.com",app).Exit=="v2ray","wildcard before application");
        Assert(policy.Decide("example.com",null).Exit=="system" && policy.Decide("myexample.com",null).Exit=="system","domain boundary and apex");
        Assert(policy.Decide("skip.com",app.ToUpperInvariant()).Exit=="route","disabled rules and app path casing");
        Assert(policy.Decide("10.1.1.1",app).Exit=="block" && policy.Decide("10.2.0.1",null).Exit=="route","longest IPv4 prefix");
        Assert(policy.Decide("2001:db8:1234:ffff::9",null).Exit=="block" && policy.Decide("2001:db8:1234:f800::2",null).Exit=="system","non-octet IPv6 prefix");
        var m=policy.Decide("host.invalid",app,[IPAddress.Parse("10.1.2.9")]);
        Assert(m.Exit=="block" && m.Pinned?.ToString()=="10.1.2.9","pin matched DNS response");
        Assert(Targets.Domain("例子.测试")=="xn--fsqu00a.xn--0zwm56d","IDN conversion");
        Assert(Targets.Network("10.1.2.3/16").Text=="10.1.0.0/16","CIDR normalization");
        Invalid(()=>Targets.Network("1.256.0.42"),"reject invalid IP");
        Invalid(()=>Targets.Network("127.1"),"reject non-canonical IPv4");
        Invalid(()=>Targets.Domain("https://example.com/test"),"reject pasted URL as domain rule");
        Invalid(()=>Targets.Domain("bad*.domain"),"reject invalid wildcard");
        Invalid(()=> (config with{V2Port=config.Port}).Validate(),"reject proxy loop");
        var r=scene.Rules[0] with {Id=Data.Id()};
        Invalid(()=> (config with{Scenes=[scene with {Rules=[..scene.Rules,r]}]}).Validate(),"reject duplicate app");
        Invalid(()=> ProxyRequest.Parse(new("POST http://example.test/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 99",[])),"reject duplicate request lengths");
        var parsed=ProxyRequest.Parse(new("GET http://example.test/something HTTP/1.1\r\nHost: other\r\nProxy-Authorization: abc",[]));
        var serialized=Encoding.ASCII.GetString(parsed.Serialize(false));
        Assert(!serialized.Contains("abc")&&!serialized.Contains("other")&&serialized.StartsWith("GET /something HTTP/1.1"),"rebuild origin authority and strip proxy credentials");
        var orig=new ManualProxy(true,"127.0.0.1:10808","localhost;*.corp.test;10.*;<local>",false,false);
        Assert(orig.Skips("git.corp.test",443)&&orig.Skips("printer",80)&&!orig.Skips("public.test",80),"manual bypass patterns");
        Assert(!ProxySettings.Owned(orig,"127.0.0.1:17891"),"leave other proxy owners alone");
        var store=new ConfigStore();
        var first=store.Load(Apps.Discover(),10808);
        store.Save(config,first);
        Assert(store.Load([],10808).Current==scene.Id,"persist config atomically");
        File.WriteAllText(Data.FileName("rules.json"),"bad json");
        Assert(store.Load([],10808).Current==first.Current && store.Warning!=null,"recover prior configuration");
    }
    static async Task TestTraffic(Config initial)
    {
        using var timeout=new CancellationTokenSource(20000);
        var ct=timeout.Token;
        var log=new Traffic();
        var scene=new Scene(Data.Id(),"session","block",[
            new(Data.Id(),"app",Environment.ProcessPath!,"Checks","route"),
            new(Data.Id(),"domain","proxy.test","","v2ray"),
            new(Data.Id(),"domain","deny.test","","block")
        ]);
        var cfg=(initial with {Current=scene.Id,Scenes=[scene],Port=FreePort(),Log=true}).Validate();
        var policy=new Policy(cfg);
        using var relay=new Relay(new(policy,new("unavailable")),new(false,"","",false,false),log,true);
        static TcpListener Listen() {var l=new TcpListener(IPAddress.Loopback,0);l.Start();return l;}
        using(var loop=Listen())
        {
            int index=Routes.BestIndex(IPAddress.Loopback);
            int port=((IPEndPoint)loop.LocalEndpoint).Port;
            using var bound=await Forward.ConnectDirect([IPAddress.Loopback],port,index,relay.Port,ct);
            using var peer=await loop.AcceptTcpClientAsync(ct);
            Assert(bound.Connected&&peer.Connected&&index>0,"explicit IPv4 interface binding (local only)");
        }
        async Task<TcpClient> Send(string request)
        {
            var client=new TcpClient();await client.ConnectAsync(IPAddress.Loopback,relay.Port,ct);
            await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes(request),ct);return client;
        }
        async Task<string> Code(string host)
        {
            using var c=await Send($"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
            return (await Head.Read(c.GetStream(),ct)).Text;
        }
        Assert((await Code("deny.test")).Contains("403"),"blocked domain fails closed");
        Assert((await Code("proxy.test")).Contains("502"),"offline proxy does not fall back");
        using(var server=Listen())
        {
            int dest=((IPEndPoint)server.LocalEndpoint).Port;
            using var client=await Send($"POST http://127.0.0.1:{dest}/info?q=a HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\n\r\nhello");
            using var conn=await server.AcceptTcpClientAsync(ct);
            var head=await Head.Read(conn.GetStream(),ct);
            var content=new byte[5];head.Rest.CopyTo(content,0);
            await conn.GetStream().ReadExactlyAsync(content.AsMemory(head.Rest.Length),ct);
            Assert(head.Text.StartsWith("POST /info?q=a HTTP/1.1") && Encoding.ASCII.GetString(content)=="hello","HTTP upload and application process lookup");
            await conn.GetStream().WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray(),ct);
            conn.Close();
            var received=await Head.Read(client.GetStream(),ct);
            // Reading a response header can complete before the relay records its
            // attribution. The test server closes this response. Wait for EOF and
            // check the exact body and log record, independent of task scheduling.
            using var payload=new MemoryStream();
            payload.Write(received.Rest);
            await client.GetStream().CopyToAsync(payload,ct);
            Assert(received.Text.StartsWith("HTTP/1.1 200 ")&&Encoding.ASCII.GetString(payload.ToArray())=="ok"&&
                log.Entries().Any(r=>r.Reason=="应用"&&r.Host=="127.0.0.1"&&r.Status=="HTTP 200"&&r.Ok),
                "HTTP relay and process attribution");
        }
        using(var server=Listen())
        {
            int dest=((IPEndPoint)server.LocalEndpoint).Port;
            using var client=await Send($"CONNECT 127.0.0.1:{dest} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nping");
            using var conn=await server.AcceptTcpClientAsync(ct);
            var data=new byte[4];
            await conn.GetStream().ReadExactlyAsync(data,ct);
            Assert(Encoding.ASCII.GetString(data)=="ping" && (await Head.Read(client.GetStream(),ct)).Text.Contains("200"),"CONNECT preserves early tunnel data");
            await conn.GetStream().WriteAsync("pong"u8.ToArray(),ct);
            await client.GetStream().ReadExactlyAsync(data,ct);
            Assert(Encoding.ASCII.GetString(data)=="pong","bidirectional CONNECT transfer");
        }
        using(var server=Listen())
        {
            int dest=((IPEndPoint)server.LocalEndpoint).Port;
            relay.Update(new(policy,new("http",dest)));
            using var client=await Send("CONNECT proxy.test:443 HTTP/1.1\r\nHost: proxy.test:443\r\n\r\n");
            using var conn=await server.AcceptTcpClientAsync(ct);
            var head=await Head.Read(conn.GetStream(),ct);
            Assert(head.Text.StartsWith("CONNECT proxy.test:443 HTTP/1.1"),"forward target through local HTTP proxy");
            await conn.GetStream().WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(),ct);
            Assert((await Head.Read(client.GetStream(),ct)).Text.Contains("200"),"local HTTP proxy acknowledgement");
        }
        foreach(bool embedded in new[]{false,true})
        {
            using var server=Listen();
            int dest=((IPEndPoint)server.LocalEndpoint).Port;
            using var engine=new Engine();
            if(embedded)
            {
                var chain=Profiles.Extract("""{"outbounds":[{"protocol":"socks","tag":"proxy","settings":{"servers":[{"address":"127.0.0.1","port":PORT}]}}]}""".Replace("PORT",dest.ToString()));
                await engine.Start(chain,FreePort());
                relay.Update(new(policy,new("http",engine.Port,Owner:engine.Pid)));
            }
            else relay.Update(new(policy,new("socks5",dest)));
            using var client=await Send("CONNECT proxy.test:443 HTTP/1.1\r\nHost: proxy.test\r\n\r\nping");
            using var conn=await server.AcceptTcpClientAsync(ct);
            var s=conn.GetStream();
            async Task<byte[]> Bytes(int n){var b=new byte[n];await s.ReadExactlyAsync(b,ct);return b;}
            var auth=await Bytes(2); await Bytes(auth[1]);await s.WriteAsync(new byte[]{5,0},ct);
            var meta=await Bytes(5);
            var host=Encoding.ASCII.GetString(await Bytes(meta[4]));
            var port=await Bytes(2);
            Assert(meta[3]==3&&host=="proxy.test"&&port[0]*256+port[1]==443,(embedded?"bundled Xray → ":"")+"SOCKS5 domain and port preserved");
            await s.WriteAsync(new byte[]{5,0,0,1,127,0,0,1,0,0},ct);
            var result=await Head.Read(client.GetStream(),ct);
            Assert(result.Text.Contains("200")&&Encoding.ASCII.GetString(await Bytes(4))=="ping",(embedded?"bundled Xray → ":"")+"SOCKS5 tunnel established");
        }
        var missing="nic:"+Guid.NewGuid().ToString("B");
        relay.Update(new(new Policy(cfg with {Scenes=[scene with {Rules=[],Fallback=missing}]}),new("unavailable")));
        Assert((await Code("missing.test")).Contains("502"),"detached VPN fails closed");
    }
}
