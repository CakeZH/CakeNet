using FlowRoute;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Collections.Concurrent;

internal static partial class Checks
{
    private sealed class LocalProbeProxy:IDisposable
    {
        readonly TcpListener listener=new(IPAddress.Loopback,0);
        readonly CancellationTokenSource cleanup=new();
        readonly X509Certificate2 certificate;
        readonly int status,delay,relay;
        public int Port=>((IPEndPoint)listener.LocalEndpoint).Port;
        public int Heads,Connects,BadHost;
        public LocalProbeProxy(X509Certificate2 cert,int response=204,int wait=0,int forward=0)
        {
            certificate=cert;status=response;delay=wait;relay=forward;
            listener.Start();
            _=Listen(cleanup.Token);
        }
        private async Task Listen(CancellationToken ct)
        {
            try{
                while(!ct.IsCancellationRequested)
                {
                    var accepted=await listener.AcceptTcpClientAsync(ct);
                    _=Respond(accepted,ct);
                }
            }catch when(ct.IsCancellationRequested){}
        }
        private static async Task<string> Headers(Stream conn,CancellationToken ct)
        {
            var bytes=new byte[8192];
            int length=0;
            while(length<bytes.Length)
            {
                if(await conn.ReadAsync(bytes.AsMemory(length,1),ct)==0)break;
                if(++length>=4&&bytes.AsSpan(length-4,4).SequenceEqual("\r\n\r\n"u8))break;
            }
            return Encoding.ASCII.GetString(bytes,0,length);
        }
        private async Task Respond(TcpClient client,CancellationToken ct)
        {
            using(client)
            try{
                using var conn=client.GetStream();
                var header=await Headers(conn,ct);
                string expected=relay!=0?"127.0.0.1:"+relay:"latency.invalid:443";
                if(!header.StartsWith("CONNECT "+expected+" ")){Interlocked.Increment(ref BadHost);return;}
                Interlocked.Increment(ref Connects);
                await conn.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(),ct);
                if(relay!=0)
                {
                    using var local=new TcpClient();
                    await local.ConnectAsync(IPAddress.Loopback,relay,ct);
                    using var dest=local.GetStream();
                    await Task.WhenAny(dest.CopyToAsync(conn,ct),conn.CopyToAsync(dest,ct));
                    return;
                }
                using var tls=new SslStream(conn);
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions{ServerCertificate=certificate},ct);
                var request=await Headers(tls,ct);
                if(!request.StartsWith("HEAD / HTTP/")||!request.Contains("Host: latency.invalid")){Interlocked.Increment(ref BadHost);return;}
                Interlocked.Increment(ref Heads);
                if(delay>0)await Task.Delay(delay,ct);
                await tls.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {status} Fixture\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),ct);
                await tls.FlushAsync(ct);
             }catch(Exception e){if(!ct.IsCancellationRequested&&Heads==0)Console.WriteLine("Fixture: "+e.GetType().Name+" "+e.Message+" "+e.InnerException?.Message);} // An early disconnect is expected in cancellation and timeout cases.
        }
        public void Dispose(){cleanup.Cancel();listener.Dispose();cleanup.Dispose();}
    }

    private static async Task LatencyChecks()
    {
        var root=Data.Folder;
        Data.Folder=Path.Combine(root,"latency");
        try
        {
            using var rsa=RSA.Create(2048);
            var csr=new CertificateRequest("CN=latency.invalid",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            var alt=new SubjectAlternativeNameBuilder();alt.AddDnsName("latency.invalid");
            csr.CertificateExtensions.Add(alt.Build());
            using var generated=csr.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddHours(1));
            // Windows SChannel requires a CNG/CAPI-backed private key. No cert store or trust list is modified.
            using var cert=X509CertificateLoader.LoadPkcs12(generated.Export(X509ContentType.Pfx),null);
            using var ok=new LocalProbeProxy(cert);
            using var denied=new LocalProbeProxy(cert,403);
            using var slow=new LocalProbeProxy(cert,204,4000);
            using var via=new LocalProbeProxy(cert,forward:ok.Port);
            var listeners=new ConcurrentBag<int>();
            HttpClient Client(Hop local)
            {
                if(ProcessMap.Owner(local.Port)!=local.Owner||local.Owner<=0)throw new IOException("wrong owner");
                listeners.Add(local.Port);
                return new HttpClient(new HttpClientHandler{
                    UseCookies=false,AllowAutoRedirect=false,
                    Proxy=new WebProxy("http://127.0.0.1:"+local.Port),
                    ServerCertificateCustomValidationCallback=(req,c,_,_)=>req.RequestUri?.Host=="latency.invalid"&&
                        c!=null&&c.RawData.AsSpan().SequenceEqual(cert.RawData)
                });
            }
            var probe=new LatencyProbe(new Uri("https://latency.invalid/"),TimeSpan.FromMilliseconds(1800),Client);
            static NodeSpec Local(int port)=>new NodeSpec("http","127.0.0.1",port,"").Checked();
            static ProbeTarget Target(string name,int port,int? previous=null)=>new(name,0,
                new NodePath(Local(port),previous is int p?Local(p):null,null));
            var batch=new[]{Target("a",ok.Port),Target("b",denied.Port),Target("c",slow.Port),Target("d",ok.Port,via.Port)};
            var config=JsonNode.Parse(probe.Build(batch,[29101,29102,29103,29104]))!;
            Assert(config["inbounds"]!.AsArray().All(i=>i!["listen"]!.ToString()=="127.0.0.1")&&
                config["outbounds"]![0]!["protocol"]!.ToString()=="blackhole","test ports are loopback only with blocked default route");
            var rules=config["routing"]!["rules"]!.AsArray();
            Assert(rules.Count==4&&rules.All(x=>x!["domain"]![0]!.ToString()=="full:latency.invalid"&&x["port"]!.ToString()=="443"),
                "each probe is restricted to the test site and port");
            Assert(config["outbounds"]![4]!["streamSettings"]!["sockopt"]!["dialerProxy"]!.ToString()=="test-out-3-1",
                "renumber nested proxy routes independently");
            using(var job=new LatencyJob(1,true,batch,probe.Run))
            {
                await job.Completion.WaitAsync(TimeSpan.FromSeconds(16));
                var report=job.Read(0);
                var r=report.Results.ToDictionary(n=>n.Id);
                Console.WriteLine("Isolated probe states "+string.Join(" ",r.Values.Select(n=>n.Id+"="+n.State))+
                    $" | CONNECT {ok.Connects}/{denied.Connects}/{slow.Connects}/{via.Connects}, HEAD {ok.Heads}/{denied.Heads}/{slow.Heads}, unexpected {ok.BadHost+denied.BadHost+slow.BadHost+via.BadHost}");
                Assert(report is {Total:4,Done:4,Running:false,Error:false,Canceled:false,Ok:2},"real Xray HTTPS tests return correct counts");
                Assert(r["a"].Ms>0&&r["d"].Ms>0&&r["b"].State=="http"&&r["c"].State=="timeout",
                    "HTTPS success, HTTP rejection and timeout belong to the right nodes");
                Assert(ok.Heads==2&&via.Connects==1&&denied.Heads==1&&slow.Heads==1,"one HEAD per node and real two-hop route");
                Assert(job.Read(2).Results.Length==2&&job.Read(4).Results.Length==0,"progress only returns new results");
                Assert(!JsonSerializer.Serialize(report,Data.Json).Contains("127.0.0.1"),"probe state contains no endpoints");
            }
            Assert(listeners.Count==4&&listeners.All(p=>ProcessMap.Owner(p)<=0),"all test listeners released on completion");
            var stored=Data.Id();
            Profiles.Encrypt(stored,JsonSerializer.SerializeToUtf8Bytes(batch[3].Path!.Outbounds()));
            using(var isolated=new LatencyJob(2,true,[new(Data.Id(),0,null),new(stored,0,null),batch[0]],probe.Run))
            {
                await isolated.Completion.WaitAsync(TimeSpan.FromSeconds(15));
                Assert(isolated.Read(0) is {Done:3,Ok:2,Error:false}&&isolated.Read(0).Results.Count(x=>x.State=="config")==1,
                    "unreadable JSON isolated without losing adjacent nodes or saved chain");
            }
            using(var cancel=new LatencyJob(3,true,Enumerable.Range(0,33).Select(i=>Target(i.ToString(),slow.Port)).ToArray(),probe.Run))
            {
                for(int i=0;i<140&&slow.Heads<2;i++)await Task.Delay(30);
                Assert(slow.Heads>=2,"cancel an active in-flight HTTPS request");
                cancel.Cancel();await cancel.Completion.WaitAsync(TimeSpan.FromSeconds(3));
                Assert(cancel.Read(0) is {Canceled:true,Running:false,Error:false,Done:0},"cancellation is separate from failures");
                Assert(listeners.All(p=>ProcessMap.Owner(p)<=0),"cancel releases every probe port");
            }
            int before=ok.Heads;
            var many=Enumerable.Range(0,171).Select(i=>Target("fixture-"+i,ok.Port)).ToArray();
            // A fast loopback batch can finish between UI samples. Measure
            // the actual begin/end events, including short-lived overlaps.
            int current=0,max=0;
            var counter=new object();
            Task Counted(ProbeTarget[] targets,Action<string> begin,Action<Reading> end,CancellationToken cancel)=>
                probe.Run(targets,id=>{lock(counter){begin(id);max=Math.Max(max,++current);}},
                    value=>{lock(counter){end(value);current--; }},cancel);
            using(var full=new LatencyJob(4,true,many,Counted))
            {
                await full.Completion.WaitAsync(TimeSpan.FromSeconds(35));
                var report=full.Read(0);
                Assert(report is {Done:171,Ok:171,Running:false}&&ok.Heads-before==171&&report.Results.Select(r=>r.Id).Distinct().Count()==171,
                    "171 simulated nodes complete through real Xray and a loopback HTTPS fixture");
                Assert(current==0&&max<=LatencyProbe.Parallelism&&max>1,"parallelism bound enforced, observed peak "+max);
            }
            await LatencyControllerChecks(ok.Port);
        }
        finally{Data.Folder=root;}
    }

    private static async Task LatencyControllerChecks(int port)
    {
        using var controller=new Controller();
        var lib=controller.Library;
        var first=new NodeSpec("http","127.0.0.1",port,"");
        lib.Add([new("A",first)],"");
        var main=lib.Book.Items[0];
        var g=lib.SaveGroup("","Chain","","",true,0,"system",main.Id,"",false);
        lib.Add([new("B",first with {Port=9})],g.Id);
        var original=lib.Targets.ToArray();
        lib.Favorite(main.Id);lib.Edit(main.Id,"Alias","",null);
        Assert(original.SequenceEqual(lib.Targets),"aliases and favorites preserve latency identity");
        lib.Edit(main.Id,"Alias","",first with {Port=8});
        Assert(original.Zip(lib.Targets).All(x=>x.First.Version!=x.Second.Version),"changing pre-proxy invalidates dependent measurements");
        var prefs=controller.Preferences;
        var cfg=controller.Settings;
        var firstDone=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var run=controller.StartLatency("",async(entries,start,end,token)=>{
            start(entries[0].Id);end(new(entries[0].Id,entries[0].Version,77,"ok"));firstDone.SetResult();
            await Task.Delay(20000,token);
        });
        await firstDone.Task.WaitAsync(TimeSpan.FromSeconds(2));
        bool blocked=false;try{controller.StartLatency("");}catch(InvalidOperationException){blocked=true;}
        Assert(blocked&&controller.Testing,"prevent duplicate runs");
        controller.ReadLatency(run.Run,0,true);
        for(int i=0;i<50&&controller.Testing;i++)await Task.Delay(20);
        Assert(controller.ReadLatency(run.Run,0) is {Canceled:true,Done:1,Ok:1},"cancel retains completed readings");
        var single=controller.StartLatency(main.Id,(e,b,f,c)=>{f(new(e[0].Id,e[0].Version,58,"ok"));return Task.CompletedTask;});
        for(int i=0;i<50&&controller.Testing;i++)await Task.Delay(20);
        Assert(controller.ReadLatency(single.Run,0) is {Done:1,Ok:1,All:false},"individual retest after stopping a batch");
        Assert(controller.Preferences==prefs&&controller.Settings==cfg&&!controller.Active,"tests preserve selected node and routing settings");
    }
}
