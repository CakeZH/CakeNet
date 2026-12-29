using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Collections.Concurrent;
using FlowRoute;

internal static partial class Checks
{
    // An isolated browser profile renders two reserved .invalid hosts in one
    // page. The document must reach the direct fixture and its script must
    // reach the proxy fixture, without either socket touching a real site.
    static async Task SplitBrowser(KnownApp chrome)
    {
        using var local=new TcpListener(IPAddress.Loopback,0);
        using var proxy=new TcpListener(IPAddress.Loopback,0);
        local.Start();proxy.Start();
        var port=FreePort();
        var node=new NodeSpec("http","203.0.113.2",((IPEndPoint)proxy.LocalEndpoint).Port,"");
        var scene=SplitSample() with{Split=new(true,SplitCatalog.Recommended,[
            new(Data.Id(),"domain","asset.split.invalid","","v2ray")
        ])};
        var plan=TunnelPlan.ForScene(new(node,null,null),node.Host,scene);
        var root=JsonNode.Parse(plan.Build(FixtureNetwork()))!;
        root["outbounds"]![1]!["settings"]!["address"]="127.0.0.1";
        root["outbounds"]!.AsArray().Last()!["settings"]=new JsonObject{["redirect"]=local.LocalEndpoint.ToString()};
        root["dns"]!["servers"]![0]="https://127.0.0.2/dns-query";
        root["inbounds"]=new JsonArray(new JsonObject{["tag"]="device",["listen"]="127.0.0.1",["port"]=port,
            ["protocol"]="http",["settings"]=new JsonObject()});
        using var timeout=new CancellationTokenSource(22000);
        var ct=timeout.Token;
        using var core=new Engine();
        await core.StartConfig(root.ToJsonString(),port,ct);
        var hits=new ConcurrentBag<string>();
        var requests=new ConcurrentBag<Task>();
        async Task Reply(TcpClient client,bool throughProxy)
        {
            using(client)
            try
            {
                var stream=client.GetStream();
                var first=await Head.Read(stream,ct);
                var header=first.Text;
                if(throughProxy)
                {
                    if(!header.StartsWith("CONNECT asset.split.invalid:80 "))return;
                    await stream.WriteAsync("HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray(),ct);
                    header=(await Head.Read(stream,ct)).Text;
                }
                string mime,body;
                if(!throughProxy&&header.StartsWith("GET /document ")&&header.Contains("Host: page.split.invalid",StringComparison.OrdinalIgnoreCase))
                {
                    hits.Add("document");mime="text/html";
                    body="<!doctype html><html><body><div id='r'></div><script src='http://asset.split.invalid/test.js'></script></body></html>";
                }
                else if(throughProxy&&header.StartsWith("GET /test.js "))
                {
                    hits.Add("script");mime="application/javascript";
                    body="document.getElementById('r').textContent='TWO-OUTLETS-OK';";
                }
                else
                {
                    await stream.WriteAsync("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray(),ct);
                    return;
                }
                var reply=$"HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nConnection: close\r\nContent-Length: {body.Length}\r\n\r\n{body}";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(reply),ct);
            }
            catch(Exception e) when(e is IOException or SocketException or OperationCanceledException or InvalidDataException){ }
        }
        async Task Serve(TcpListener listener,bool proxied)
        {
            try
            {
                while(!ct.IsCancellationRequested)requests.Add(Reply(await listener.AcceptTcpClientAsync(ct),proxied));
            }
            catch(OperationCanceledException)when(ct.IsCancellationRequested){ }
        }
        var a=Serve(local,false);var b=Serve(proxy,true);
        var start=Apps.StartInfo(chrome.Path,port);
        start.CreateNoWindow=true;start.WindowStyle=ProcessWindowStyle.Hidden;
        start.RedirectStandardOutput=true;start.RedirectStandardError=true;
        int index=start.ArgumentList.IndexOf(start.ArgumentList.First(x=>x.StartsWith("--user-data-dir=")));
        start.ArgumentList[index]="--user-data-dir="+Data.FileName("SplitBrowser");
        foreach(var arg in new[]{"--headless=new","--disable-background-networking","--disable-component-update","--disable-sync","--disable-default-apps",
            "--disable-extensions","--disable-quic","--disable-gpu","--disable-features=OptimizationHints,HttpsUpgrades","--no-pings",
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1","--dump-dom","http://page.split.invalid/document"})start.ArgumentList.Add(arg);
        using var browser=Process.Start(start)!;
        using var job=Engine.AttachJob(browser);
        try
        {
            var output=browser.StandardOutput.ReadToEndAsync(ct);
            _=browser.StandardError.ReadToEndAsync(ct);
            await browser.WaitForExitAsync(ct);
            var page=await output;
            Assert(hits.Contains("document")&&hits.Contains("script")&&page.Contains("TWO-OUTLETS-OK"),
                "real Chromium loads one page over both selective Xray outlets on loopback");
        }
        finally
        {
            timeout.Cancel();
            if(!browser.HasExited)browser.Kill(true);
            await Task.WhenAll(a,b);await Task.WhenAll(requests);
        }
    }

    static async Task BrowserCheck(KnownApp chrome,Config cfg)
    {
        // No external destination. Every proxy connection either reaches this fixture or is rejected.
        using var fixture=new TcpListener(IPAddress.Loopback,0);fixture.Start();
        int targetPort=((IPEndPoint)fixture.LocalEndpoint).Port;
        var appRule=new Rule(Data.Id(),"app",chrome.Path,chrome.Name,"v2ray");
        var scene=new Scene(Data.Id(),"Browser QA","block",[appRule]);
        var config=(cfg with {Scenes=[scene],Current=scene.Id,Log=true,Port=FreePort()}).Validate();
        var traffic=new Traffic();
        using var relay=new Relay(new(new(config),new("http",targetPort)),new(false,"","",false,false),traffic);
        var start=Apps.StartInfo(chrome.Path,relay.Port);
        start.CreateNoWindow=true;
        start.WindowStyle=ProcessWindowStyle.Hidden;
        start.RedirectStandardOutput=true;
        start.RedirectStandardError=true;
        foreach(var arg in new[]{"--headless=new","--disable-background-networking","--disable-component-update","--disable-sync","--disable-default-apps",
            "--disable-extensions","--disable-quic","--disable-gpu","--disable-features=OptimizationHints","--no-pings","--dump-dom",
            "http://test.flowroute.invalid/test"})start.ArgumentList.Add(arg);
        using var timeout=new CancellationTokenSource(17000);
        var ct=timeout.Token;
        using var process=Process.Start(start)!;
        var output=process.StandardOutput.ReadToEndAsync();
        _=process.StandardError.ReadToEndAsync();
        using var job=Engine.AttachJob(process);
        bool received=false;
        try
        {
            var server=Task.Run(async()=>{
                while(!ct.IsCancellationRequested)
                {
                    using var c=await fixture.AcceptTcpClientAsync(ct);
                    var stream=c.GetStream();
                    var head=await Head.Read(stream,ct);
                    if(head.Text.StartsWith("GET http://test.flowroute.invalid/test "))
                    {
                        received=true;
                        await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\nConnection: close\r\n\r\nFLOW-LOCAL-OK"u8.ToArray(),ct);
                    }
                    else if(head.Text.StartsWith("GET http://test.flowroute.invalid/favicon.ico "))
                        await stream.WriteAsync("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"u8.ToArray(),ct);
                    else await stream.WriteAsync("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray(),ct);
                }
            });
            await process.WaitForExitAsync(ct);
            var page=await output.WaitAsync(ct);
            var result=traffic.Entries().FirstOrDefault(e=>e.Host=="test.flowroute.invalid" && e.Status=="HTTP 200");
            Console.WriteLine("Browser ownership: "+result?.App+" | "+result?.Reason+" | "+result?.Status);
            Assert(received && page.Contains("FLOW-LOCAL-OK") && result is {Ok:true,Reason:"应用"},"real Chromium executable rule reaches local proxy fixture");
        }
        finally
        {
            timeout.Cancel();
            if(!process.HasExited) process.Kill(true);
        }
    }
}
