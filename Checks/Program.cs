using FlowRoute;
using System.Net;
using System.Net.Sockets;
using System.Diagnostics;
using System.Text;

internal static partial class Checks
{
    internal static int Count;
    internal static void Assert(bool valid,string reason)
    {
        if(!valid) throw new Exception(reason);
        Count++;
        Console.WriteLine("PASS "+reason);
    }
    internal static int FreePort()
    {
        using var socket=new TcpListener(IPAddress.Loopback,0);
        socket.Start();return ((IPEndPoint)socket.LocalEndpoint).Port;
    }
    static async Task Main(string[] args)
    {
        if(args.Length==1&&args[0]=="--ssh-route"){SshRoutePreview();return;}
        if(args.Length==1&&args[0]=="--read-orca")
        {
            using var app=OrcaDesktop.Inspect();
            Assert(app.Pid>0&&app.Birth>0,"current signed Orca desktop owns the expected socket, no connection attempted");
            return;
        }
        if(args.Length==1&&args[0]=="--read-mesh")
        {
            await ReadLocalMesh();
            return;
        }
        if(args.Length==1 && args[0]=="--read-local")
        {
            await CheckLocalImport();
            return;
        }
        Data.Folder=Path.Combine(Environment.CurrentDirectory,"work","qa","tests-"+Data.Id());
        Directory.CreateDirectory(Data.Folder);
        if(args.Contains("--embedded"))
        {
            await TestEmbedded();Console.WriteLine($"Passed {Count} embedded client checks.");return;
        }
        if(args.Contains("--ssh-cross"))
        {
            await SshDesktopCheck();Console.WriteLine($"Passed {Count} SSH integration checks.");return;
        }
        if(args.Contains("--ssh"))
        {
            await SshChecks(); Console.WriteLine($"Passed {Count} SSH checks.");return;
        }
        if(args.Contains("--mesh"))
        {
            await MeshTests(); Console.WriteLine($"Passed {Count} mesh checks.");return;
        }
        if(args.Contains("--latency"))
        {
            await LatencyChecks(); Console.WriteLine($"Passed {Count} latency checks.");return;
        }
        var summary=SupportSummary.Describe(false,true,true,false,true,false,"invalid https://service.invalid/private?token=do-not-share");
        Assert(!summary.Contains("service.invalid")&&!summary.Contains("do-not-share")&&summary.Contains("外联已暂停")&&
            summary.Split(Environment.NewLine).Length==6&&!summary.Contains(Environment.UserName+"\\",StringComparison.OrdinalIgnoreCase),
            "local support summary contains six fixed status fields without runtime details");
        var normal=SupportSummary.Describe(true,false,false,true,false,true,"145.0.2.4 ignored-test-value");
        Assert(normal.Contains("WebView2 145")&&!normal.Contains("ignored-test-value")&&normal.Contains("全部代理")&&
            normal.Contains("代理已开启")&&normal.Contains("开启时已通过"),"support summary includes only browser major and coarse connection state");
        var view=Networks.Snapshot();
        var current=ProxySettings.Read();
        if(args.Contains("--split"))
        {
            await SplitTests();
            if(args.Contains("--browser"))await SplitBrowser(Apps.Discover().First(x=>x.Kind=="chrome"));
            Assert(current==ProxySettings.Read(),"split dry run left Windows settings alone");
            Console.WriteLine($"Passed {Count} split checks.");
            return;
        }
        if(args.Contains("--protected"))
        {
            await DeviceTests(Config.Initial([],10808),view);
            Assert(current==ProxySettings.Read(),"protection dry run left Windows settings alone");
            Console.WriteLine($"Passed {Count} protection checks.");
            return;
        }
        Console.WriteLine($"Adapters {view.Adapters.Length} | routes {view.Routes.Length} | manual proxy {current.Enabled} | auto {current.Auto}");
        foreach(var route in view.Routes.Where(r=>r.Network.EndsWith("/0")))
            Console.WriteLine($"default via idx {route.Index}, metric {route.Metric}+{route.InterfaceMetric}");
        var apps=Apps.Discover();
        var config=Config.Initial(apps,10808).Validate();
        Assert(apps.Count>0 && config.Scenes.Count==1&&config.Active.Fallback=="v2ray"&&config.Active.Rules.Count==0,"detect applications and validate initial config");
        Assert(view.Adapters.Any(x=>x.Online)&&view.Routes.Any(x=>x.Network.EndsWith("/0")),"read network adapters and system routes");
        var ip=IPAddress.Parse("203.0.113.1");
        Assert(Routes.BestIndex(ip)>0,"read best interface without sending traffic");
        var sample=Profiles.Extract("""{"outbounds":[{"protocol":"socks","tag":"proxy","settings":{"servers":[{"address":"127.0.0.1","port":9}]}}]}""");
        string key=Data.Id();
        Profiles.Encrypt(key,sample);
        Assert(Profiles.Decrypt(key).SequenceEqual(sample),"Windows DPAPI round trip");
        Profiles.Forget(key);
        int port=FreePort();
        await Engine.Check(sample,port);
        using(var engine=new Engine())
        {
            await engine.Start(sample,port);
            Assert(engine.Running,"start bundled engine on loopback");
        }
        Assert(ProcessMap.Owner(port)<1,"stop owned engine and free its socket");
        if(args.Contains("--check-existing"))
        {
            var prefs=EnginePrefs.Load();
            Assert(File.Exists(prefs.FilePath),"locate existing v2rayN");
            var chain=prefs.ReadSource();
            Console.WriteLine("Active protocol types "+Profiles.Summary(chain));
            await Engine.Check(chain,FreePort());
            Assert(true,"native Xray -test accepts in-memory chain, no outbound connection");
        }
        PolicyCases(config);
        await DeviceTests(config,view);
        await SshChecks();
        await MeshTests();
        await TestEmbedded();
        await TestTraffic(config);
        await SavedNodeCheck();
        await LibraryChecks();
        await LatencyChecks();
        if(args.Contains("--browser"))
        {
            var chrome=apps.First(x=>x.Kind=="chrome");
            await BrowserCheck(chrome,config);
            await SplitBrowser(chrome);
        }
        Assert(current==ProxySettings.Read(),"system proxy unchanged");
        Console.WriteLine($"Passed {Count} checks.");
    }
    static async Task SavedNodeCheck()
    {
        string dir=Data.Folder;
        Data.Folder=Path.Combine(dir,"saved-node");
        Directory.CreateDirectory(Data.Folder);
        try
        {
            var file=Data.FileName("fixture.json");
            File.WriteAllText(file,"""{"outbounds":[{"tag":"proxy","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":9,"users":[{"user":"fixture","pass":"saved-private-sample"}]}]}}]}""");
            using(var controller=new Controller())
            {
                controller.SavePreferences(new("internal","current","",FreePort(),[]),controller.Settings);
                await controller.StoreNode(file,"fixture");
                var checkScene=new Scene(Data.Id(),"standalone","v2ray",[]);
                await controller.Apply(controller.Settings with{Current=checkScene.Id,Scenes=[checkScene],Port=FreePort()});
            }
            File.Delete(file);
            Assert(!Directory.EnumerateFiles(Data.Folder).Any(f=>File.ReadAllText(f).Contains("saved-private-sample")),"saved credentials are not plaintext");
            using var restored=new Controller();
            Assert(restored.Preferences.Source!="current" && restored.Preferences.Mode=="internal" && restored.Preferences.FilePath=="","saved profile selected without v2rayN path");
            Assert(restored.SelectedPath==null&&!restored.Active,"legacy JSON is never sent to the elevated worker");
            using(var engine=new Engine())
            {
                await engine.Start(restored.SelectedBytes(),FreePort());
                Assert(engine.Running,"legacy profile can still be checked locally after original JSON is removed");
            }
            restored.ForgetNode(restored.Preferences.Source);
            Assert(!Directory.EnumerateFiles(Data.Folder,"node-*.bin").Any(),"deleting a saved profile removes the encrypted copy");
        }
        finally{Data.Folder=dir;}
    }
}
