using System.Diagnostics;
using System.Text;
using FlowRoute;

internal static partial class Checks
{
    private static async Task TestEmbedded()
    {
        await OrcaChecks();
        var entry=UserOptions.Open();
        Assert(entry.Icon=="Ink","new launch defaults to Ink");
        Data.Write(Data.FileName("interface.json"),new{Icon="Clay",Mesh="installed"});
        Assert(UserOptions.Open()==new UserOptions("Clay"),"existing icon survives retired provider preference");
        foreach(var style in new[]{"Cedar","Clay","Classic","Ink"})
        {
            var saved=(entry with{Icon=style}).Save();
            Assert(UserOptions.Open()==saved,"persist selected icon "+style);
        }
        Invalid(()=>new UserOptions("../other").Save(),"icon names cannot select arbitrary resources");
        Assert(!File.ReadAllText(Data.FileName("interface.json")).Contains("mesh",StringComparison.OrdinalIgnoreCase),"no retained provider selection");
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
        using var embedded=new NativeLink();
        Assert((await embedded.Read()).State=="stopped"&&!embedded.IsOpen&&!Directory.Exists(LinkProcess.Home),
            "reading disconnected built-in status neither starts service nor creates account");
        int pid;
        using(var child=new LinkProcess())
        {
            pid=child.Id;
            var reply=child.Call(new{op="probe"});
            Assert(child.Alive&&reply.GetProperty("version").GetString()=="1"&&!reply.GetProperty("running").GetBoolean()&&
                reply.GetProperty("protocol").GetInt32()==2&&reply.GetProperty("orca").GetBoolean()&&reply.GetProperty("ssh").GetBoolean()&&reply.GetProperty("web").GetBoolean()&&!reply.GetProperty("directOnly").GetBoolean()&&reply.GetProperty("zrok").GetBoolean(),
                "private helper handshake with embedded Orca and SSH support, still offline");
            foreach(string command in new[]{"orcaStart","orcaStop","sshStart","sshStop","connect","webStart","webOpen","card"})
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
        await embedded.Start();
        var identity=(await embedded.Read()).Self!;
        var card=await embedded.Card();
        Assert(LinkProcess.Saved&&(await embedded.Read()).State=="pair"&&card.StartsWith("CN1.")&&MeshSnapshot.IsIdentity(identity.DeviceId),"identity initialized without sending packets");
        var stored=File.ReadAllBytes(Path.Combine(LinkProcess.Home,"direct.v1"));
        Assert(!Encoding.UTF8.GetString(stored).Contains("Identity")&&!Encoding.UTF8.GetString(stored).Contains(card[4..32]),"private pair protected by Windows DPAPI");
        bool self=false;
        try{await embedded.Pair(card,"192.168.40.2",(_,_)=>true);}catch(InvalidDataException){self=true;}
        Assert(self,"cannot pair the host with itself");
        await embedded.Close();
        await embedded.Start();
        Assert((await embedded.Read()).Self==identity&&card==await embedded.Card(),"restores identity without reconnecting or opening a listener");
        await embedded.Close();
        string exe=Directory.GetFiles(Path.Combine(LinkProcess.Home,"Runtime"),"*.exe").Single();
        // Only the disposable test copy under the random QA folder is touched.
        File.AppendAllText(exe,"fixture");
        Invalid(()=>{using var bad=new LinkProcess();},"do not launch a changed cached helper");
    }
}
