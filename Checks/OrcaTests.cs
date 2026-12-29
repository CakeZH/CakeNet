using FlowRoute;
using System.Text.Json;

internal static partial class Checks
{
    private static async Task OrcaChecks()
    {
        using var app=new EmbeddedTailscale();
        Assert(!app.IsOpen&&app.Orca==null,"Orca interconnect is off on startup");
        await app.StopOrca();
        Assert(!app.IsOpen,"stop never launches the network core");
        Assert(OrcaDesktop.Port==6768&&OrcaDesktop.Loopback=="127.0.0.1:17668","only the desktop service and loopback address are defined");
        Assert(OrcaDesktop.PrivateEndpoint("100.68.0.7")=="100.68.0.7:6768","pairing address uses the selected private IPv4");
        Invalid(()=>OrcaDesktop.PrivateEndpoint("127.0.0.1"),"no host overrides in the private endpoint");
        Invalid(()=>OrcaDesktop.PrivateEndpoint("100.68.0.7:42"),"no port overrides in the private endpoint");
        Assert(!OrcaDesktop.SupportedPath("Orca.exe")&&!OrcaDesktop.SupportedPath(Path.Combine(Data.Folder,"Orca.exe")),
            "do not trust executables from the working directory");
        using(var f=File.OpenRead(Environment.ProcessPath!))
        {
            Assert(!OrcaDesktop.Signed(f),"other programs cannot authorize a local Orca tunnel");
            Assert(!VerifiedPublisher.Matches(f,"SignPath Foundation"),"reject a program without the expected verified publisher");
        }
        MeshSnapshot Parse(string platform="macOS",string peer="remoteFixture",bool sharing=true,bool builtIn=true,bool online=true,
            bool enabled=true,string issue="",long owner=717,string local="unitSelf")
        {
            var payload=JsonSerializer.SerializeToUtf8Bytes(new{
                BackendState="Running",
                Self=new{ID="unitSelf",UserID=717,OS="windows",TailscaleIPs=new[]{"100.64.1.1"},Online=true},
                Peer=new{test=new{ID="remoteFixture",HostName="Local Mac",UserID=owner,OS=platform,Online=online,
                    TailscaleIPs=new[]{"100.64.1.2"},InNetworkMap=true}},
                orca=new{active=enabled,self=local,peer,address="100.64.1.2",share=sharing,ready=true,
                    inbound=2,outbound=1,issue,untrustedExtraData="notForUI"}});
            var item=MeshSnapshot.Parse(payload,builtIn);
            Assert(payload.All(x=>x==0),"discard the raw status after projection");
            return item;
        }
        var both=Parse();
        Assert(both.Orca is {Active:true,Shared:true,Ready:true,FromMac:true,ToMac:true},"Orca two independent directions");
        var client=new TestOrcaClient(both);
        var manager=new MeshManager(client,(_,_)=>true);
        var state=await manager.Load();
        var json=JsonSerializer.Serialize(state,Data.Json);
        Assert(state.Items.Single().OrcaTarget&&!json.Contains("unitSelf")&&!json.Contains("remoteFixture")&&!json.Contains("notForUI"),
            "project only the selected Mac and bounded state to the UI");
        Assert(Parse(sharing:false).Orca is {Shared:false,FromMac:false,Ready:false,ToMac:true},"outbound only masks reverse channel");
        Assert(Parse(builtIn:false).Orca==null,"installed Tailscale cannot signal built-in Orca readiness");
        Assert(Parse("windows").Orca?.Active==false&&Parse(peer:"other").Orca?.Active==false&&
            Parse(online:false).Orca?.Active==false&&Parse(owner:718).Orca?.Active==false&&Parse(local:"another").Orca?.Active==false,
            "Mac identity, host and account changes invalidate channel state");
        Assert(Parse(issue:"arbitrary error").Orca?.Issue=="","do not surface untrusted error strings");
        Assert(Parse(enabled:false,issue:"closed").Orca is {Active:false,Issue:"closed"},"closed channel gives a safe reason");
        bool wasRefused=false;
        try{await app.StartOrca(both.Self!,true);}catch(InvalidOperationException){wasRefused=true;}
        Assert(wasRefused&&!app.IsOpen,"no service attached by passing the local Windows machine");
    }
    private sealed class TestOrcaClient(MeshSnapshot value) : IMeshClient
    {
        public Task<MeshSnapshot> Read()=>Task.FromResult(value);
        public Task Toggle(bool start)=>throw new NotSupportedException();
        public Task<MeshPing> Ping(string ip)=>throw new NotSupportedException();
        public Task Send(string ip,string name,Stream stream,IProgress<long> progress,CancellationToken cancel)=>throw new NotSupportedException();
    }
}
