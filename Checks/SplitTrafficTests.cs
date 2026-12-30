using FlowRoute;
using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;

internal static partial class Checks
{
    // Exercise UDP process attribution too. Peer discovery and direct traffic
    // use UDP, which Windows tracks separately from TCP. Restrict both test
    // outlets to explicit loopback sinks and require an actual round trip.
    private static async Task LinkDatagram(string config,bool localLink)
    {
        var root=JsonNode.Parse(config)!;
        int port=DualPort();
        using var local=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
        using var proxy=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
        foreach(var output in root["outbounds"]!.AsArray())
        {
            var tag=output!["tag"]!.ToString();
            if(tag is not ("local" or "proxy"))continue;
            output["protocol"]="freedom";
            output["settings"]=new JsonObject{["redirect"]=(tag=="local"?local:proxy).Client.LocalEndPoint!.ToString()};
        }
        // Substitute only the source identity. The tested process is the
        // check runner, and the embedded client never has a test mode.
        string linkPath=Apps.InstalledPath(LinkProcess.RuntimePath).Replace('\\','/');
        string testPath=Apps.InstalledPath(Environment.ProcessPath!).Replace('\\','/');
        var rules=root["routing"]!["rules"]!.AsArray();
        bool replaced=false;
        foreach(var rule in rules)
        {
            if(rule!["process"] is not JsonArray paths)continue;
            if(paths.Any(p=>p!.ToString()==Path.GetFileNameWithoutExtension(LinkProcess.FileName)))
                paths.Add(Path.GetFileNameWithoutExtension(testPath));
            if(paths.Count==1&&paths[0]!.ToString()==linkPath)
            {
                paths[0]=testPath;
                replaced=true;
            }
        }
        Assert(replaced==localLink,"UDP fixture has the expected exact path preference");
        root["inbounds"]=new JsonArray(new JsonObject{["tag"]="device",["listen"]="127.0.0.1",["port"]=port,
            ["protocol"]="dokodemo-door",["settings"]=new JsonObject{["address"]="127.0.0.2",["port"]=3478,["network"]="tcp,udp"}});
        LocalTestResolvers(root);
        using var core=new Engine();
        using var limit=new CancellationTokenSource(8000);
        var ct=limit.Token;
        await core.StartConfig(root.ToJsonString(),port,ct);
        var input=new IPEndPoint(IPAddress.Loopback,port);
        var stack=System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties();
        while(!stack.GetActiveUdpListeners().Contains(input))await Task.Delay(15,ct);
        foreach(var bind in new[]{IPAddress.Loopback,IPAddress.Any})
        {
            using var client=new UdpClient(AddressFamily.InterNetwork);
            client.ExclusiveAddressUse=true;
            client.Client.Bind(new IPEndPoint(bind,0));
            byte[] bytes=Encoding.ASCII.GetBytes("Synthetic private connection test "+bind);
            await client.SendAsync(bytes,input,ct);
            while(local.Available==0&&proxy.Available==0)await Task.Delay(10,ct);
            var destination=local.Available>0?local:proxy;
            var received=await destination.ReceiveAsync(ct);
            await destination.SendAsync(received.Buffer,received.RemoteEndPoint,ct);
            var echoed=await client.ReceiveAsync(ct);
            Assert((destination==local)==localLink&&local.Available==0&&proxy.Available==0&&bytes.SequenceEqual(echoed.Buffer),
                "Xray UDP round trip at "+bind+" via "+(localLink?"local":"proxy")+" per embedded transport preference");
        }
    }

    // Exercise actual Xray dispatch and Windows process attribution without a TUN,
    // a real DNS service or a network change. Both outlets terminate on loopback.
    private static async Task SplitTraffic(Scene scene)
    {
        using var proxy=new TcpListener(IPAddress.Loopback,0);
        using var local=new TcpListener(IPAddress.Loopback,0);
        proxy.Start();local.Start();
        int port=FreePort();
        var peer=new NodeSpec("http","203.0.113.2",((IPEndPoint)proxy.LocalEndpoint).Port,"");
        var plan=TunnelPlan.ForScene(new(peer,null,null),peer.Host,scene);
        var root=JsonNode.Parse(plan.Build(FixtureNetwork()))!;
        root["outbounds"]![1]!["settings"]!["address"]="127.0.0.1";
        root["outbounds"]!.AsArray().Last()!["settings"]=new JsonObject{["redirect"]=local.LocalEndpoint.ToString()};
        LocalTestResolvers(root);
        var sniff=root["inbounds"]![0]!["sniffing"]!.DeepClone();
        root["inbounds"]=new JsonArray(new JsonObject{["tag"]="device",["listen"]="127.0.0.1",["port"]=port,
            ["protocol"]="socks",["settings"]=new JsonObject{["auth"]="noauth",["udp"]=false},["sniffing"]=sniff});
        if(plan.LocalLink)
        {
            // The real network host never accepts test URLs. Bind the same
            // generated exact-path rule to the signed Windows test client.
            var route=root["routing"]!["rules"]!.AsArray().Single(rule=>
                rule!["process"] is JsonArray a&&a.Count==1&&a[0]!.ToString()==Apps.InstalledPath(LinkProcess.RuntimePath).Replace('\\','/'))!;
            route["process"]![0]=Apps.InstalledPath(Path.Combine(Environment.SystemDirectory,"curl.exe")).Replace('\\','/');
        }
        using var core=new Engine();
        using var timeout=new CancellationTokenSource(18000);
        var token=timeout.Token;
        await core.StartConfig(root.ToJsonString(),port,token);

        async Task<NetworkStream> To(TcpClient client,IPAddress address,int targetPort)
        {
            await client.ConnectAsync(IPAddress.Loopback,port,token);
            var stream=client.GetStream();
            await stream.WriteAsync(new byte[]{5,1,0},token);
            var hello=new byte[2];await stream.ReadExactlyAsync(hello,token);
            if(hello[0]!=5||hello[1]!=0)throw new IOException("SOCKS fixture greeting");
            byte[] request=[5,1,0,1,..address.GetAddressBytes(),(byte)(targetPort>>8),(byte)targetPort];
            await stream.WriteAsync(request,token);
            var answer=new byte[10];await stream.ReadExactlyAsync(answer,token);
            if(answer[0]!=5||answer[1]!=0||answer[3]!=1)throw new IOException("SOCKS fixture request");
            return stream;
        }

        async Task Expect(NetworkStream sender,bool proxied,string name,string target="127.0.0.2:443")
        {
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(token);
            limit.CancelAfter(4000);
            while(!proxy.Pending()&&!local.Pending())await Task.Delay(10,limit.Token);
            bool viaProxy=proxy.Pending();
            using var received=await (viaProxy?proxy:local).AcceptTcpClientAsync(limit.Token);
            using var reader=new StreamReader(received.GetStream());
            string? first=await reader.ReadLineAsync(limit.Token);
            if(viaProxy)
            {
                while(await reader.ReadLineAsync(limit.Token) is {Length:>0}){ }
                await received.GetStream().WriteAsync("HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray(),limit.Token);
                _=await reader.ReadLineAsync(limit.Token);
            }
            await received.GetStream().WriteAsync("OK"u8.ToArray(),limit.Token);
            var ack=new byte[2];await sender.ReadExactlyAsync(ack,limit.Token);
            string prefix=viaProxy?"CONNECT "+target+" ":"GET / ";
            Assert(ack.AsSpan().SequenceEqual("OK"u8)&&viaProxy==proxied&&first?.StartsWith(prefix,StringComparison.Ordinal)==true&&!proxy.Pending()&&!local.Pending(),
                "real Xray loopback "+name+(proxied?" via proxy":" via local"));
        }
        async Task Web(string host,bool proxied,string? label=null)
        {
            using var client=new TcpClient(AddressFamily.InterNetwork);
            var stream=await To(client,IPAddress.Parse("127.0.0.2"),443);
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),token);
            await Expect(stream,proxied,label??host);
        }
        async Task TlsHello(string host,bool proxied)
        {
            using var client=new TcpClient(AddressFamily.InterNetwork);
            var stream=await To(client,IPAddress.Parse("127.0.0.2"),443);
            using var tls=new SslStream(stream,false);
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(token);limit.CancelAfter(4500);
            var hello=tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions{TargetHost=host},limit.Token);
            while(!proxy.Pending()&&!local.Pending())await Task.Delay(10,limit.Token);
            bool viaProxy=proxy.Pending();
            using(var incoming=await (viaProxy?proxy:local).AcceptTcpClientAsync(limit.Token))
            {
                var read=incoming.GetStream();
                if(viaProxy)
                {
                    var reader=new StreamReader(read,Encoding.ASCII,false,1024,true);
                    var connect=await reader.ReadLineAsync(limit.Token);
                    if(connect?.StartsWith("CONNECT 127.0.0.2:443 ")!=true)throw new IOException("unexpected test TLS destination");
                    while(await reader.ReadLineAsync(limit.Token) is {Length:>0}){ }
                    await read.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(),limit.Token);
                }
                var record=new byte[6];await read.ReadExactlyAsync(record,limit.Token);
                Assert(record[0]==22&&record[5]==1&&proxied==viaProxy,"real TLS ClientHello selected by SNI "+host+(proxied?" via proxy":" via local"));
            }
            // Neither outlet runs a TLS server. Stop after the ClientHello.
            try{await hello;}catch(Exception ex) when(ex is IOException or System.Security.Authentication.AuthenticationException){}
        }
        async Task Tool(bool enabled)
        {
            var image=Path.Combine(Environment.SystemDirectory,"curl.exe");
            if(!File.Exists(image))return;
            var start=new ProcessStartInfo(image){CreateNoWindow=true,UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true};
            foreach(var arg in new[]{"-q","--silent","--max-time","5","--noproxy","never.invalid","--proxy","socks5://127.0.0.1:"+port,
                "http://127.0.0.2:443/"})start.ArgumentList.Add(arg);
            using var process=Process.Start(start)!;
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(token);limit.CancelAfter(5500);
            while(!proxy.Pending()&&!local.Pending())await Task.Delay(10,limit.Token);
            bool viaProxy=proxy.Pending();
            using var incoming=await (viaProxy?proxy:local).AcceptTcpClientAsync(limit.Token);
            var stream=incoming.GetStream();
            using var reader=new StreamReader(stream);
            if(viaProxy)
            {
                while(await reader.ReadLineAsync(limit.Token) is {Length:>0}){ }
                await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(),limit.Token);
            }
            var get=await reader.ReadLineAsync(limit.Token);
            while(await reader.ReadLineAsync(limit.Token) is {Length:>0}){ }
            await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"u8.ToArray(),limit.Token);
            await process.WaitForExitAsync(limit.Token);
            Assert(get?.StartsWith("GET / ")==true&&process.ExitCode==0&&await process.StandardOutput.ReadToEndAsync(limit.Token)=="OK"&&enabled==viaProxy,
                "real Windows curl executable follows the command-line group switch "+(enabled?"on":"off"));
        }
        if(scene.CurrentRules.Any(r=>r.Kind=="app"))
        {
            await Web("ordinary.example",true,"custom process path precedes default");
            await Web("files.sample.test",true,"custom process path precedes domain");
            using var blocked=new TcpClient(AddressFamily.InterNetwork);
            var stream=await To(blocked,IPAddress.Parse("127.0.0.2"),443);
            await stream.WriteAsync("GET / HTTP/1.1\r\nHost: private.sample.test\r\n\r\n"u8.ToArray(),token);
            bool closed;
            try{closed=await stream.ReadAsync(new byte[1],token)==0;}catch(IOException e) when(e.InnerException is SocketException){closed=true;}
            Assert(closed&&!proxy.Pending()&&!local.Pending(),"real Xray domain block precedes custom app without connecting to either outlet");
            return;
        }

        if(scene.CurrentRules.Count>0)
        {
            await Web("a.example.org",false,"exact name wins over wildcard of same length");
            await Web("b.example.org",true,"wildcard subdomain");
            await Web("example.org",false,"wildcard excludes parent");
            await Web("mail.google.com",false,"custom site precedes service list");
            // Xray can recover a previously cached fake address from
            // visible HTTP/TLS metadata. Without a name the IP must be dropped.
            using(var recovered=new TcpClient(AddressFamily.InterNetwork))
            {
                var visible=await To(recovered,IPAddress.Parse("198.19.239.2"),443);
                await visible.WriteAsync("GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\n"u8.ToArray(),token);
                await Expect(visible,true,"recovered cached domain without forwarding a stale IP","www.google.com:443");
            }
            using var stale=new TcpClient(AddressFamily.InterNetwork);
            var stream=await To(stale,IPAddress.Parse("198.19.239.3"),443);
            await stream.WriteAsync("opaque stale address\r\n"u8.ToArray(),token);
            bool closed;
            try{closed=await stream.ReadAsync(new byte[1],token)==0;}catch(IOException e) when(e.InnerException is SocketException){closed=true;}
            Assert(closed&&!proxy.Pending()&&!local.Pending(),"real Xray drops an unrecognized temporary DNS address without an outlet");
            return;
        }
        await Web("ordinary.example",false);
        await Web("mail.google.com",true);
        await Web("chatgpt.com",true);
        await Web("stream.googlevideo.com",true);
        await Web("github.com",scene.Split!.Groups.Contains("source"));
        await Web("notgoogle.com",false);
        await Tool(scene.Split.Groups.Contains("tools")&&!plan.LocalLink);
        if(!scene.Split.Groups.Contains("tools"))
        {
            await TlsHello("www.google.com",true);
            await TlsHello("api.openai.com",true);
            await TlsHello("www.youtube.com",true);
            await TlsHello("ordinary.example",false);
        }
        using var dns=new TcpClient(AddressFamily.InterNetwork);
        var dnsStream=await To(dns,IPAddress.Parse("127.0.0.2"),53);
        byte[] q=[..ProtectedDns.Query()[..12],3,119,119,119,6,103,111,111,103,108,101,3,99,111,109,0,0,1,0,1];
        byte[] packet=[0,(byte)q.Length,..q];await dnsStream.WriteAsync(packet,token);
        var len=new byte[2];await dnsStream.ReadExactlyAsync(len,token);
        var reply=new byte[BinaryPrimitives.ReadUInt16BigEndian(len)];
        await dnsStream.ReadExactlyAsync(reply,token);
        Assert(reply.Length>=q.Length+16&&reply[0]==q[0]&&reply[1]==q[1]&&reply[7]==1&&reply[^4]==198&&reply[^3]==19&&
            !proxy.Pending()&&!local.Pending(),"real Xray answers a selected DNS lookup from the reserved local mapping");
        using var opaque=new TcpClient(AddressFamily.InterNetwork);
        var payload=await To(opaque,new IPAddress(reply[^4..]),443);
        await payload.WriteAsync("opaque non-HTTP test\r\n"u8.ToArray(),token);
        await Expect(payload,true,"mapped domain with no visible hostname","www.google.com:443");
    }
}
