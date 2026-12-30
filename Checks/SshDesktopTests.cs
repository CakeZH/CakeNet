using FlowRoute;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

internal static partial class Checks
{
    // Runs only on request. A freshly built Go test package hosts a private
    // pair of devices with HTTP and SSH fixtures on loopback.
    // No production process or data directory participates in this test.
    static async Task SshDesktopCheck()
    {
        var root=Directory.GetCurrentDirectory();
        string binary=Path.Combine(root,"work","dependencies","CakeNet.Direct.test.exe");
        if(!File.Exists(binary))throw new InvalidOperationException("Build the test core using NativeLink/build.ps1 -Test.");
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(105));
        var ct=limit.Token;
        var options=new ProcessStartInfo(binary){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,RedirectStandardInput=true,
            WorkingDirectory=Path.Combine(root,"NativeLink"),StandardInputEncoding=new System.Text.UTF8Encoding(false)};
        options.ArgumentList.Add("-test.run=^TestDesktopPair$");
        options.ArgumentList.Add("-test.timeout=96s");
        options.Environment["CAKENET_TEST_SSH_CROSS"]="1";
        using var child=Process.Start(options)??throw new IOException();
        using var job=Engine.AttachJob(child);
        var errors=child.StandardError.ReadToEndAsync(ct);
        var report=new System.Text.StringBuilder();
        var hubs=new List<(SshPipes Hub,CancellationTokenSource Life)>();
        var sessions=0;
        try
        {
            while(await child.StandardOutput.ReadLineAsync(ct) is string line)
            {
                const string marker="CAKENET_TEST_LISTEN ";
                if(!line.StartsWith(marker,StringComparison.Ordinal))
                {
                    if(report.Length<2000)report.AppendLine(line);
                    continue;
                }
                if(!int.TryParse(line[marker.Length..],out int port)||port is <1024 or >65535||hubs.Count>=6||
                    ProcessMap.Owner(port)!=child.Id)throw new IOException("Unexpected fixture owner");
                var life=CancellationTokenSource.CreateLinkedTokenSource(ct);
                var hub=new SshPipes(child.Id,life,async(pipe,session)=>{
                    using var socket=SshRoute.BindSocket(IPAddress.Loopback,NetworkInterface.LoopbackInterfaceIndex);
                    if(ProcessMap.Owner(port)!=child.Id)throw new IOException();
                    await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback,port),session);
                    if(ProcessMap.Owner(port)!=child.Id||!SshRoute.Pinned(socket,NetworkInterface.LoopbackInterfaceIndex))throw new IOException();
                    using var server=new NetworkStream(socket,ownsSocket:false);
                    Interlocked.Increment(ref sessions);
                    await SshBroker.Pump(server,pipe,session);
                });
                hubs.Add((hub,life));
                await child.StandardInput.WriteLineAsync(hub.Ticket.AsMemory(),ct);
                await child.StandardInput.FlushAsync(ct);
            }
            await child.WaitForExitAsync(ct);
            if(child.ExitCode!=0)throw new Exception("SSH private cross-process test failed "+report+" "+new string((await errors).Take(400).ToArray()));
            await Task.WhenAll(hubs.Select(v=>v.Hub.Completion)).WaitAsync(ct);
            Assert(hubs.Count==6&&sessions==6&&hubs.All(v=>v.Life.IsCancellationRequested),
                "Two mutual TLS links, SSH and intranet web access through the desktop broker with and without loopback Xray, all six pipes revoked");
        }
        finally
        {
            foreach(var (_,life) in hubs) {life.Cancel();life.Dispose();}
            if(!child.HasExited)child.Kill(true);
        }
    }
}
