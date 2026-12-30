using FlowRoute;
using System.Text.Json;

internal static partial class Checks
{
    private static async Task OrcaChecks()
    {
        using var app=new NativeLink();
        Assert(!app.IsOpen&&app.Orca==null,"Orca interconnect is off on startup");
        await app.StopOrca();
        Assert(!app.IsOpen,"stop never launches the network core");
        Assert(OrcaDesktop.Port==6768&&OrcaDesktop.Loopback=="127.0.0.1:17668","only the desktop service and loopback address are defined");
        Assert(!OrcaDesktop.SupportedPath("Orca.exe")&&!OrcaDesktop.SupportedPath(Path.Combine(Data.Folder,"Orca.exe")),
            "do not trust executables from the working directory");
        using(var f=File.OpenRead(Environment.ProcessPath!))
        {
            Assert(!OrcaDesktop.Signed(f),"other programs cannot authorize a local Orca tunnel");
            Assert(!VerifiedPublisher.Matches(f,"SignPath Foundation"),"reject a program without the expected verified publisher");
        }
        var on=PairStatus(orca:true);
        var off=PairStatus(orca:true,online:false);
        Assert(on.Orca is {Active:true,Shared:true}&&on.OrcaPeer==on.Peers[0].DeviceId,"pair identity bound to Orca");
        Assert(off.Orca is {Issue:"reconnecting",ToMac:false,FromMac:false},"recovery hides live controls");
    }
}
