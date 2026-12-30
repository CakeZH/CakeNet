using FlowRoute;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

internal static partial class Checks
{
    private static Scene SplitSample()=>new("newScene","日常分流","system",[
        new(Data.Id(),"app",@"C:\Apps\Chrome.exe","浏览器","v2ray"),
        new(Data.Id(),"app",@"C:\Apps\Code.exe","旧编辑器","system")
    ],Split:new(true,SplitCatalog.Recommended,[]));

    private static async Task SplitTests()
    {
        var net=FixtureNetwork();
        var scene=SplitSample();
        Config Valid(Scene s)=>new Config(s.Id,[s],[]).Validate();
        var normalized=Valid(scene);
        var split=scene.Split!;
        var node=new NodeSpec("socks","203.0.113.2",8443,"");
        TunnelPlan Plan(Scene s)=>TunnelPlan.ForScene(new(node,null,null),node.Host,s);
        var active=Plan(scene);
        var config=active.Build(net);
        await Engine.CheckConfig(config);
        Assert(true,"pinned Xray accepts selective TUN with protected DNS, application rules and service lists");
        var raw=JsonNode.Parse(config)!;
        var outs=raw["outbounds"]!.AsArray();
        var routing=raw["routing"]!["rules"]!.AsArray();
        Assert(outs[0]!["protocol"]!.ToString()=="blackhole"&&outs.Count(o=>o!["protocol"]!.ToString()=="freedom")==1&&
            outs.Last()!["settings"]!["targetStrategy"]!.ToString()=="ForceIPv4"&&
            LeakCoverage(raw["inbounds"]![0]!["settings"]!["autoSystemWfpBlockLeak"]!),
            "one guarded direct outbound with full Xray operating-system protection");
        Assert(routing[0]!["outboundTag"]!.ToString()=="proxy"&&routing[2]!["outboundTag"]!.ToString()=="dns-out"&&
            routing[^1]!["outboundTag"]!.ToString()=="proxy"&&routing[^2]!["outboundTag"]!.ToString()=="local"&&
            routing[^2]!["process"]!.AsArray().Count==26&&raw["dns"]!["servers"]![0]!.ToString()==TunnelPlan.DnsUrl,
            "proxied DNS and conservative fallback for unidentified processes");
        Assert(!config.Contains("Chrome.exe")&&!config.Contains("C:/Apps/Code.exe")&&
            config.Contains("Orca")&&config.Contains("Codex")&&config.Contains("codex-code-mode-host")&&!config.Contains("git-remote-https")&&!config.Contains("Code - Insiders"),
            "legacy whole-browser policy left untouched and separate from the new app list");
        Assert(JsonSerializer.Deserialize<Config>(JsonSerializer.Serialize(normalized,Data.Json),Data.Json)!.Validate().Active.Selective&&
            JsonSerializer.Deserialize<TunnelPlan>(JsonSerializer.Serialize(active,Data.Json),Data.Json)!.Build(net)==config,
            "profile and privileged session round trips preserve selected bundles");
        var all=scene with{Split=split with{Enabled=false}};
        Assert(!Plan(all).Build(net).Contains("freedom")&&Plan(all).Build(net)==Plan(scene with{Split=null}).Build(net),
            "disabling selective routing restores the old full-tunnel profile exactly");
        var preferred=scene with{Split=split with{LocalLink=true}};
        var withLocal=Plan(preferred);
        var localConfig=withLocal.Build(net);
        await Engine.CheckConfig(localConfig);
        var localJson=JsonNode.Parse(localConfig)!;
        string link=LinkProcess.RuntimePath,normalizedPath=Apps.InstalledPath(link).Replace('\\','/');
        var exits=localJson["routing"]!["rules"]!.AsArray();
        var expected=raw["inbounds"]!.DeepClone();
        expected[0]!["settings"]!["autoSystemWfpBlockLeak"]=ProtectedMesh.LeakProtection(TunnelPlan.Base(net),true);
        Assert(!active.LocalLink&&withLocal.LocalLink&&
            JsonSerializer.Deserialize<TunnelPlan>(JsonSerializer.Serialize(withLocal,Data.Json),Data.Json)!.Build(net)==localConfig&&
            JsonNode.DeepEquals(localJson["dns"],raw["dns"])&&JsonNode.DeepEquals(localJson["inbounds"],expected)&&
            JsonNode.DeepEquals(localJson["outbounds"],raw["outbounds"])&&exits.Take(5).Select(x=>x!.ToJsonString()).SequenceEqual(routing.Take(5).Select(x=>x!.ToJsonString())),
            "only explicit private port guard handoff and link routing change, preserving DNS, IPv6 and address pool protection");
        Assert(exits[5]!["process"]!.AsArray().Count==1&&exits[5]!["process"]![0]!.ToString()==normalizedPath&&
            exits[5]!["outboundTag"]!.ToString()=="local"&&exits[6]!["outboundTag"]!.ToString()=="proxy",
            "local preference applies to one version-specific embedded image, before the generic process rule");
        Assert(SplitPolicy.Preview(scene,"example.org",link).Exit=="v2ray"&&SplitPolicy.Preview(preferred,"example.org",link).Exit=="direct"&&
            SplitPolicy.Preview(preferred,"example.org",link.ToUpperInvariant()).Exit=="direct"&&
            SplitPolicy.Preview(preferred,"example.org",Path.Combine(@"C:\Elsewhere",LinkProcess.FileName)).Exit=="v2ray"&&
            SplitPolicy.Preview(preferred,"example.org","Orca.exe").Exit=="v2ray"&&SplitPolicy.Preview(preferred,"example.org","CakeNet.exe").Exit=="v2ray"&&
            SplitPolicy.Preview(preferred,"chatgpt.com","chrome.exe").Exit=="v2ray"&&SplitPolicy.Preview(preferred,"100.72.33.7",link).Exit=="block",
            "same filename outside the private runtime, AI, desktop, browser and device destinations retain their policy");
        var denyFirst=preferred with{Split=preferred.Split! with{Rules=[new(Data.Id(),"domain","blocked.example","","block")]}};
        Assert(SplitPolicy.Preview(denyFirst,"blocked.example",link).Exit=="block","blocking stays ahead of local preference");
        Assert(Plan(preferred with{Split=preferred.Split! with{Enabled=false}}).Build(net)==Plan(all).Build(net),
            "full tunnel discards saved local transport preference");
        Invalid(()=>(withLocal with{Packs=null}).Build(net),"reject a forced local link in full-tunnel mode");
        var minimal=Plan(scene with{Split=new(true,[],[])}).Build(net);
        Assert(!minimal.Contains("fakedns")&&!minimal.Contains("domain:google.com")&&!minimal.Contains("Orca"),"all service groups may be turned off");
        await Engine.CheckConfig(minimal);
        await SplitDnsCacheTests(active,Plan(all),net);
        Invalid(()=>(active with{Packs=["missing"]}).Build(net),"unknown group denied by privileged configuration builder");
        Invalid(()=>Valid(scene with{Split=split with{Groups=["orca","orca"]}}),"duplicate group selection denied");
        Invalid(()=>Valid(scene with{Rules=[new(Data.Id(),"domain","example.test","","direct")]}),"full mode rejects direct destinations");
        Invalid(()=>(active with{Rules=[new(Data.Id(),"domain","example.test","","system")]}).Build(net),"legacy exits never grant local access in the elevated split profile");
        Assert(!TunnelPlan.PoolAvailable([new("198.18.0.0/15","other",7,0,0,"",false)])&&
            !TunnelPlan.PoolAvailable([new("198.19.85.1/32","other",7,0,0,"",false)])&&TunnelPlan.PoolAvailable(net.Routes),
            "refuse existing routes that conflict with the temporary DNS pool");

        foreach(var app in new[]{"Orca.exe","orca.exe","codex.exe","Codex.exe","codex-code-mode-host.exe"})
            Assert(SplitPolicy.Preview(scene,"plain.example",app).Exit=="v2ray","editor or assistant always uses proxy "+app);
        foreach(var app in new[]{"chrome.exe","msedge.exe","Code.exe","git.exe","git-remote-https.exe","Cursor.exe","claude.exe","python.exe","node.exe","my-app.exe"})
            Assert(SplitPolicy.Preview(scene,"plain.example",app).Exit=="direct","ordinary application uses local connection "+app);
        foreach(var target in new[]{"google.com","accounts.google.com","mail.google.com","google.com.hk","drive.google.com",
            "gemini.google.com","fonts.gstatic.com","youtube.com","music.youtube.com","youtu.be","i.ytimg.com","r3.test.googlevideo.com",
            "chatgpt.com","auth.openai.com","api.openai.com","cdn.oaistatic.com","files.oaiusercontent.com"})
            Assert(SplitPolicy.Preview(scene,target,"chrome.exe").Exit=="v2ray","service suffix maps to proxy "+target);
        var more=scene with{Split=split with{Groups=SplitCatalog.Groups.Select(g=>g.Id).ToArray()}};
        foreach(var name in new[]{"github.com","raw.githubusercontent.com","objects.githubusercontent.com",
            "api.githubcopilot.com","gitlab.com","pypi.org","registry.npmjs.org","claude.ai"})
            Assert(SplitPolicy.Preview(scene,name).Exit=="direct"&&SplitPolicy.Preview(more,name).Exit=="v2ray","optional code or AI site "+name);
        foreach(var app in new[]{"Code.exe","git.exe","git-remote-https.exe","Cursor.exe","claude.exe","node.exe","python.exe"})
            Assert(SplitPolicy.Preview(more,"plain.example",app).Exit=="v2ray","optional coding program "+app);
        await Engine.CheckConfig(Plan(more).Build(net));
        foreach(var name in new[]{"notgoogle.com","google.com.evil.example","chatgpt.com.example","youtube-invalid.example","news.example","github.com.cn"})
            Assert(SplitPolicy.Preview(scene,name).Exit=="direct","respect dot boundaries on "+name);
        Assert(SplitPolicy.Preview(scene,"https://WWW.Google.com/search?q=sample").Target=="www.google.com",
            "preview retains only the normalized host, never a query string");
        var custom=scene with{Split=split with{ Rules=[
            new(Data.Id(),"domain","*.sample.test","","v2ray"),
            new(Data.Id(),"domain","files.sample.test","","direct"),
            new(Data.Id(),"domain","a.sample.test","","direct"),
            new(Data.Id(),"domain","private.sample.test","","block"),
            new(Data.Id(),"app",Environment.ProcessPath!,"Checks","v2ray"),
            new(Data.Id(),"ip","203.0.113.0/24","","v2ray"),
            new(Data.Id(),"ip","203.0.113.8/32","","direct"),
            new(Data.Id(),"domain","ignored.test","","v2ray",false)
        ]}};
        custom=Valid(custom).Active;
        Assert(SplitPolicy.Preview(custom,"private.sample.test","Orca.exe").Exit=="block"&&
            SplitPolicy.Preview(custom,"files.sample.test","Orca.exe").Exit=="v2ray"&&
            SplitPolicy.Preview(custom,"files.sample.test").Exit=="direct"&&SplitPolicy.Preview(custom,"a.sample.test").Exit=="direct"&&
            SplitPolicy.Preview(custom,"sub.sample.test").Exit=="v2ray"&&SplitPolicy.Preview(custom,"sample.test").Exit=="direct"&&
            SplitPolicy.Preview(custom,"ignored.test").Exit=="direct","block then app then domain specificity, with disabled rules ignored");
        Assert(SplitPolicy.Preview(custom,"203.0.113.8").Exit=="direct"&&SplitPolicy.Preview(custom,"203.0.113.9").Exit=="v2ray"&&
            SplitPolicy.Preview(custom,"2001:db8::2").Exit=="block"&&SplitPolicy.Preview(custom,"127.0.0.1").Exit=="system"&&
            SplitPolicy.Preview(custom,"100.64.1.1").Exit=="block","longest prefix with no bypass of IPv6, loopback or device handling");
        await Engine.CheckConfig(Plan(custom).Build(net));
        Assert(true,"Xray accepts mixed custom and built-in domain, IP and process rules");
        Assert(SplitPolicy.Preview(custom,"regular.example",Path.GetFileName(Environment.ProcessPath!)).Exit=="v2ray",
            "a unique executable filename in the preview uses its custom path rule");
        SplitGuardTests(net);
        await LinkDatagram(config,false);
        await LinkDatagram(localConfig,true);
        await SplitTraffic(scene);
        await SplitTraffic(more);
        await SplitTraffic(more with{Split=more.Split! with{LocalLink=true}});
        await SplitTraffic(custom);
        var exceptions=scene with{Split=split with{Rules=[
            new(Data.Id(),"domain","*.example.org","","v2ray"),
            new(Data.Id(),"domain","a.example.org","","direct"),
            new(Data.Id(),"domain","mail.google.com","","direct")
        ]}};
        await SplitTraffic(exceptions);
        var named=custom with{Split=custom.Split! with{Rules=[..custom.CurrentRules,new(Data.Id(),"app",
            @"C:\Alternative\"+Path.GetFileName(Environment.ProcessPath!),"Other","direct")]}};
        Invalid(()=>SplitPolicy.Preview(named,"www.google.com",Path.GetFileName(Environment.ProcessPath!)),"ambiguous executable names require a full path");
        Assert(SplitPolicy.Preview(named,"www.google.com",@"C:\Alternative\"+Path.GetFileName(Environment.ProcessPath!)).Exit=="direct",
            "full application path resolves ambiguity and explicit app choice takes precedence");
        Assert(Valid(TunnelPlan.ProtectedScene(custom)).Active.CurrentRules.All(r=>r.Enabled),"selective view preserves a valid scene after filtering disabled rules");
    }
}
