using System.Diagnostics;
using System.Text;
using FlowRoute;

internal static partial class Checks
{
    private static async Task TestEmbedded()
    {
        await OrcaChecks();
        var entry=UserOptions.Open();
        Assert(entry.Icon=="Ink"&&entry.Mesh=="auto","new launch defaults to Ink and auto provider selection");
        Assert(entry.Embedded(false,false)&&entry.Embedded(false,true)&&entry.Embedded(true,false)&&!entry.Embedded(true,true),
            "no installed software needed, preserve a running installed client");
        foreach(var style in new[]{"Cedar","Clay","Classic","Ink"})
        {
            var saved=(entry with{Icon=style,Mesh="embedded"}).Save();
            Assert(UserOptions.Open()==saved&&saved.Embedded(true,true),"persist selected icon and built-in mode "+style);
        }
        Invalid(()=>new UserOptions("../other","auto").Save(),"icon names cannot select arbitrary resources");
        Invalid(()=>new UserOptions("Cedar","server").Save(),"reject unknown provider");
        var resources=typeof(LinkProcess).Assembly;
        foreach(var name in new[]{"Ink","Cedar","Clay","Classic","App"})
        {
            using var ico=resources.GetManifestResourceStream("FlowRoute.UI."+name+".ico")!;
            byte[] h=new byte[150];ico.ReadExactly(h);
            Assert(h[2]==1&&h[4]==9&&Enumerable.Range(0,9).Select(i=>(int)h[6+i*16]).SequenceEqual(new[]{16,20,24,32,40,48,64,128,0}),
                "nine native Windows sizes for "+name);
        }
        byte[] Digest(string name)
        {
            using var file=resources.GetManifestResourceStream("FlowRoute.UI."+name+".ico")!;
            return System.Security.Cryptography.SHA256.HashData(file);
        }
        Assert(Digest("App").SequenceEqual(Digest("Ink"))&&!Digest("Ink").SequenceEqual(Digest("Classic")),"Windows program icon matches selected monochrome slice");
        using var embedded=new EmbeddedTailscale();
        Assert((await embedded.Read()).State=="stopped"&&!embedded.IsOpen&&!Directory.Exists(LinkProcess.Home),
            "reading disconnected built-in status neither starts service nor creates account");
        Assert(EmbeddedTailscale.IsSignIn("https://login.tailscale.com/a/Example_token-123")&&
            new[]{"https://login.tailscale.com.other.invalid/a/x","https://user@login.tailscale.com/a/a","https://login.tailscale.com/admin",
            "http://login.tailscale.com/a/test","https://login.tailscale.com/a/a?q=1","https://login.tailscale.com/a/x\n","file:///foo","https://other.invalid/a/b"}
            .All(x=>!EmbeddedTailscale.IsSignIn(x)),"only canonical Tailscale browser authorization URLs");
        var state=MeshSnapshot.Parse(Encoding.UTF8.GetBytes("""{"BackendState":"NeedsLogin","canLogin":true,"AuthURL":"https://invalid.example/"}"""));
        Assert(state is {State:"login",CanLogin:true,Self:null,Peers.Length:0},"guarded login state excludes internal credentials");
        var blocked=MeshSnapshot.Parse(Encoding.UTF8.GetBytes("""{"BackendState":"NeedsLogin","authBlocked":true}"""));
        Assert(blocked is {State:"blocked-login",CanLogin:false},"unsupported interactive login cannot launch a URL");
        var info=EmbeddedTailscale.RemoteCommand(41500);
        Assert(info.FileName==Path.Combine(Environment.SystemDirectory,"mstsc.exe")&&!info.UseShellExecute&&
            info.ArgumentList.SequenceEqual(new[]{"/v:127.0.0.1:41500","/prompt","/public"}),"embedded Windows RDP launches fixed local destination with explicit credentials");
        Invalid(()=>EmbeddedTailscale.RemoteCommand(443),"no privileged loopback port");
        Invalid(()=>EmbeddedTailscale.RemoteCommand(65536),"no out-of-range loopback port");

        using var reader=new MemoryStream(new byte[]{1,2,3,4});
        using var output=new MemoryStream();
        LinkProcess.CopyExact(reader,output,3,null,CancellationToken.None);
        Assert(reader.ReadByte()==4&&output.ToArray().SequenceEqual(new byte[]{1,2,3}),"framing preserves the following message");
        bool shortRead=false;
        try{LinkProcess.CopyExact(reader,output,1,null,CancellationToken.None);}catch(EndOfStreamException){shortRead=true;}
        Assert(shortRead,"truncated stream fails closed");
        var folder=Path.Combine(Data.Folder,"download-fixture");
        Directory.CreateDirectory(folder);
        var save=Path.Combine(folder,"document.txt");
        Invalid(()=>InboxSave.Destination(@"\\server\share\pick"),"cannot save inbox to network files");
        Invalid(()=>InboxSave.Destination(save+":stream"),"forbid alternate output streams");
        Invalid(()=>InboxSave.Destination(save+".lnk"),"decline shell shortcuts on receipt");
        bool aborted=false;
        try{await InboxSave.Store(save,4,file=>file.WriteAsync(new byte[]{1,2,3}).AsTask());}catch(IOException){aborted=true;}
        Assert(aborted&&!Directory.EnumerateFiles(folder).Any(),"incomplete incoming file never committed");
        await InboxSave.Store(save,4,file=>file.WriteAsync(new byte[]{1,2,3,4}).AsTask());
        Assert(File.ReadAllBytes(save).Length==4&&File.ReadAllText(save+":Zone.Identifier").Contains("ZoneId=3"),"received file retains Windows Internet zone mark");
        Invalid(()=>InboxSave.Destination(save),"never overwrite existing local files");

        // Probe only. This frame does not start tsnet, open network connections or
        // communicate with an installed client. The embedded binary itself is used.
        int pid;
        using(var child=new LinkProcess())
        {
            pid=child.Id;
            var reply=child.Call(new{op="probe"});
            Assert(child.Alive&&reply.GetProperty("version").GetString()=="1.106.8"&&!reply.GetProperty("running").GetBoolean()&&
                reply.GetProperty("protocol").GetInt32()==1&&reply.GetProperty("orca").GetBoolean()&&reply.GetProperty("ssh").GetBoolean()&&reply.GetProperty("routeRefresh").GetBoolean(),
                "private helper handshake with embedded Orca and SSH support, still offline");
            foreach(string command in new[]{"orcaStart","orcaStop","sshStart","sshStop","routeRefresh"})
            {
                bool deniedBeforeLogin=false;
                try{child.Call(new{op=command});}catch(LinkRefusal){deniedBeforeLogin=true;}
                Assert(deniedBeforeLogin,"no "+command+" before explicit login");
            }
            bool denied=false;
            try{child.Call(new{op="unknown"});}catch(LinkRefusal){denied=true;}
            Assert(denied&&!LinkProcess.Saved,"unauthorized helper action rejected without enrollment");
        }
        bool exited=true;
        try{using var process=Process.GetProcessById(pid);exited=process.HasExited;}catch(ArgumentException){}
        Assert(exited,"helper exits on owner pipe close");
        using(var interrupted=new LinkProcess())
        {
            using var childProcess=Process.GetProcessById(interrupted.Id);
            interrupted.Call(new{op="probe"});
            interrupted.Abort();interrupted.Abort();
            Assert(childProcess.WaitForExit(3000)&&!interrupted.Alive&&!LinkProcess.Saved,
                "emergency stop terminates only the embedded helper and does not enroll or erase an identity");
        }
        string exe=Directory.GetFiles(Path.Combine(LinkProcess.Home,"Runtime"),"*.exe").Single();
        // Only the disposable test copy under the random QA folder is touched.
        File.AppendAllText(exe,"fixture");
        Invalid(()=>{using var bad=new LinkProcess();},"do not launch a changed cached helper");
    }
}
