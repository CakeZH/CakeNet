using FlowRoute;
using System.Diagnostics;

internal static partial class Checks
{
    static async Task MacAccessChecks()
    {
        var login=new MacRequest("mac_fixture").Checked();
        using var link=new NativeLink();
        await link.StopMac();
        Assert(!link.IsOpen&&!link.UsingMac&&link.Mac==null,"stopping Mac access never opens the network core");
        foreach(var bad in new[]{"","-oProxyCommand=something","admin@target","x;cmd","bad\nuser","a b","$(id)",new string('a',65)})
            Invalid(()=>(login with{User=bad}).Checked(),"reject invalid local username");
        foreach(var port in new[]{-1,0,21,53,445,65536})
            Invalid(()=>login.Command(PairPeer,port),"require an ephemeral local entry");
        foreach(var peer in new[]{"","10.1.2.3","localhost","ssh-key","-F","wss://target","100.65.1.1",new string('a',65)})
            Invalid(()=>login.Command(peer,50111),"terminal requires the exact paired device identifier");
        foreach(var sample in new[]{login,new MacRequest("local"),new MacRequest("account-2")})
        {
            var cmd=sample.Command(PairPeer,50111);
            Assert(!cmd.UseShellExecute&&cmd.FileName==MacRequest.Client&&cmd.ArgumentList[^1]=="127.0.0.1"&&
                cmd.ArgumentList.Contains("HostKeyAlias=cakenet-mac-"+PairPeer)&&!cmd.ArgumentList.Contains("-D")&&!cmd.ArgumentList.Contains("-R")&&
                !cmd.ArgumentList.Contains("-L")&&!cmd.ArgumentList.Contains("-N")&&
                cmd.ArgumentList.Contains("ClearAllForwardings=yes"),"one system client, exact Mac identity and no dynamic or reverse forwarding");
            if(!File.Exists(cmd.FileName))continue;
            cmd.CreateNoWindow=true;
            cmd.ArgumentList.Insert(0,"-G");
            cmd.RedirectStandardOutput=cmd.RedirectStandardError=cmd.RedirectStandardInput=true;
            using var ssh=Process.Start(cmd)!;
            ssh.StandardInput.Close();
            var output=ssh.StandardOutput.ReadToEndAsync();
            var errors=ssh.StandardError.ReadToEndAsync();
            await ssh.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(8));
            var lines=(await output).Replace("\r","").Split('\n');await errors;
            var forwards=lines.Where(s=>s.StartsWith("localforward ")).ToArray();
            Assert(ssh.ExitCode==0&&new[]{"hostkeyalias cakenet-mac-"+PairPeer,"hostname 127.0.0.1","port 50111","stricthostkeychecking ask",
                "forwardagent no","forwardx11 no","gatewayports no"}.All(lines.Contains)&&
                forwards.Length==0,"Windows OpenSSH confirms terminal login without forwarding or making a network connection");
        }
    }
}
