using FlowRoute;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Runtime.InteropServices;

internal static partial class Checks
{
    static async Task SshProfileChecks()
    {
        // Data.Folder always points to a fresh fixture directory for this group.
        var name="training-task.member-0123+guest.team-research-servers.ws";
        var raw="ssh -CAXY "+name+"@gateway.example.test";
        var profile=SshProfile.Parse(raw);
        Assert(profile.Address==""&&profile.Login==name&&profile.Flags=="CAXY"&&profile.Host=="gateway.example.test"&&
            profile.Original()==raw&&profile.Forwards,"long compound SSH account, all original flags and hostname round-trip, still unresolved");
        Assert(SshProfile.Parse("ssh -C -A -X -Y "+name+"@GATEWAY.EXAMPLE.TEST").Original()==raw,
            "safe separate option groups canonicalize to the same SSH command");
        Assert(SshProfile.Parse("ssh dev@192.168.3.84") is {Address:"192.168.3.84",Flags:"",Forwards:false},
            "private literal profiles do not need DNS");
        foreach(string invalid in new[]{"","ssh","ssh @gateway.example.test","ssh user@","ssh -i secret user@example.test",
            "ssh -oProxyCommand=x dev@example.test","ssh -p 65535 dev@example.test","ssh -CAXYa test@example.test","ssh -XX user@x.test",
            "ssh -F /tmp/evil user@example.test","ssh -J jump user@example.test","ssh user@example.test somecommand","ssh user@example.test;x",
            "ssh dev@gateway.example.test\nexit","ssh dev@example.test\r","ssh dev@foo.example.test\0",
            "ssh member+test@example.test:22","ssh %USER%@example.test","ssh -bad@example.test","ssh a@@example.test",
            "ssh -C +foo@example.test","ssh dev@*.example.test","ssh a@localhost","ssh a@foo.localhost","ssh dev@my.dev.local",
            "ssh dev@1.1.1.1","ssh dev@::1","ssh dev@127.0.0.1","ssh dev@100.64.0.1","ssh dev@169.254.169.254",
            "ssh dev@198.19.1.1","ssh dev@127.1","ssh dev@0x7f000001","ssh dev@127.0.0.256","ssh a@-foo.test",
            "ssh a@user:pass@example.test","ssh a@https://example.test","ssh -C user@foo..test","ssh $(calc)@example.test",
            "ssh "+new string('a',129)+"@gateway.example.test",new string('a',513)})
            Invalid(()=>SshProfile.Parse(invalid),"reject SSH options, shell syntax, invalid account or unsafe host");
        const string address="10.24.18.6";
        foreach(string invalid in new[]{"","172.33.100.4","100.111.0.2","198.19.10.1","10.0.0.0/8","::1","1.1.1.1"})
            Invalid(()=>profile.Pin(invalid),"reject arbitrary address for saved command");
        Invalid(()=>SshProfile.Parse("ssh user@192.168.4.51").Pin(address),"a literal profile cannot be silently redirected");
        Invalid(()=>SshCommand.BuildSaved(PairSelf,profile),"no bridge command before the server is resolved");
        var pinned=profile.Pin(address);
        var safe=SshCommand.BuildSaved(PairSelf,pinned.ForSession(false));
        var original=SshCommand.BuildSaved(PairSelf,pinned.ForSession(true));
        Assert(safe.StartsWith("ssh -C -a -x -S none ")&&original.StartsWith("ssh -CAXY -S none ")&&
            safe.EndsWith(" -o HostName=127.0.0.1 "+name+"@gateway.example.test")&&safe.Contains("HostKeyAlias=gateway.example.test -p 2222 ")&&
            !safe.Contains(address)&&safe.Contains("StrictHostKeyChecking=ask")&&safe.Contains("ProxyCommand=none")&&
            safe.Contains("ClearAllForwardings=yes")&&profile.Address=="","transport uses CakeNet only, original identity retained, forwarding separately opted into");
        Assert(safe.Contains(" -o ServerAliveInterval=30 -o ServerAliveCountMax=6 ")&&
            original.Contains(" -o ServerAliveInterval=30 -o ServerAliveCountMax=6 ")&&pinned.Original()==raw,
            "only the generated transport has keepalives with headroom beyond the two-minute recovery period");
        // Use the Windows OpenSSH parser, when present, with no user config,
        // no network connection and only synthetic fixture values.
        var parser=Path.Combine(Environment.SystemDirectory,"OpenSSH","ssh.exe");
        if(File.Exists(parser))
        {
            var start=new ProcessStartInfo(parser){UseShellExecute=false,CreateNoWindow=true,
                RedirectStandardOutput=true,RedirectStandardError=true,RedirectStandardInput=true};
            foreach(var arg in new[]{"-G","-F","none"}.Concat(safe.Split(' ').Skip(1)))start.ArgumentList.Add(arg);
            using var ssh=Process.Start(start)!;
            ssh.StandardInput.Close();
            var text=ssh.StandardOutput.ReadToEndAsync();
            var errors=ssh.StandardError.ReadToEndAsync();
            await ssh.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(8));
            var parsed=(await text).Replace("\r","").Split('\n');
            await errors;
            Assert(ssh.ExitCode==0&&new[]{"hostname 127.0.0.1","port 2222","hostkeyalias gateway.example.test",
                "stricthostkeychecking ask","clearallforwardings yes","permitlocalcommand no","forwardagent no",
                "forwardx11 no","compression yes","serveraliveinterval 30","serveralivecountmax 6"}.All(parsed.Contains),
                "OpenSSH config-only parse confirms keepalives and original identity with forwarding disabled");
        }
        foreach(var flags in new[]{"","A","X","Y","C","CX","CY","AXY","CAXY"})
        {
            var variant=pinned with{Flags=flags};
            var enabled=SshCommand.BuildSaved(PairSelf,variant.ForSession(true));
            var disabled=SshCommand.BuildSaved(PairSelf,variant.ForSession(false));
            Assert(disabled.Contains(" -a -x ")&&enabled.Contains(" -a ")==!flags.Contains('A')&&
                enabled.Contains(" -x ")==!(flags.Contains('X')||flags.Contains('Y'))&&
                enabled.Contains("ForwardX11Trusted=no")== (flags.Contains('X')&&!flags.Contains('Y')),"SSH agent and X11 flags are bounded by the saved request");
        }

        Assert(SshProfiles.Read()==null&&SshProfiles.View()==null,"a new account has no stored SSH destination");
        SshProfiles.Save(profile);
        var rawFile=File.ReadAllBytes(SshProfiles.Location);
        var view=JsonSerializer.Serialize(SshProfiles.View(),Data.Json);
        Assert(SshProfiles.Get(profile.Key)==profile&&SshProfiles.View() is {Mask:"",Domain:true,Broken:false}&&
            new[]{name,profile.Host,raw}.All(s=>!view.Contains(s)&&rawFile.AsSpan().IndexOf(Encoding.UTF8.GetBytes(s))<0&&
            rawFile.AsSpan().IndexOf(Encoding.Unicode.GetBytes(s))<0),"current-user protection excludes account and host from page and file plaintext");
        bool refused=false;
        try{SshProfiles.Save(pinned);}catch(InvalidOperationException){refused=true;}
        Assert(refused&&SshProfiles.Read()==profile,"a new import cannot overwrite an existing command");
        SshProfiles.Save(pinned,profile.Key);
        bool stale=false;
        try{SshProfiles.Forget(profile.Key);}catch(InvalidOperationException){stale=true;}
        Assert(stale&&SshProfiles.Read()==pinned&&SshProfiles.View()!.Mask=="10.•••.•••.6"&&
            !JsonSerializer.Serialize(SshProfiles.View()).Contains(address),"only the confirmed generation may be removed, usable address never rendered");
        File.WriteAllBytes(SshProfiles.Location,[1,2,3]);
        Invalid(()=>SshProfiles.Read(),"damaged data is not interpreted as a command");
        Assert(SshProfiles.View() is {Broken:true}&&File.ReadAllBytes(SshProfiles.Location).Length==3,"a damaged profile is preserved for the owner");
        SshProfiles.Forget("");
        Assert(!File.Exists(SshProfiles.Location),"explicit removal clears the fixture");
        await SshLookupChecks();
    }

    static async Task SshLookupChecks()
    {
        const string host="address.example.test",ip="10.21.3.12";
        Assert((SshLookup.Options(true)&SshLookup.CacheOnly)!=0&&(SshLookup.Options(false)&SshLookup.CacheOnly)==0&&
            (SshLookup.Options(true)&0x1880)==0x1880&&(SshLookup.Options(false)&0x1880)==0x1880,
            "explicit DNS is cache-only under protection, no suffix search, NetBT or multicast in either mode");
        var a=new SshLookup.Answer(host,ip);
        var cname=new SshLookup.Answer(host,"Destination.example.test.",true);
        Assert(SshLookup.Select(host,[a,a,new("other.example.test","10.0.0.5")],false)==ip&&
            SshLookup.Select(host,[cname,new("destination.example.test",ip)],true)==ip,
            "follow just the requested A or CNAME chain with one unique private result");
        foreach(var set in new SshLookup.Answer[][]{
            [],[new("unrelated.example.test",ip)],[a,new(host,"8.8.8.8")],[a,new(host,"10.1.3.8")],[a,cname],
            [cname,new("destination.example.test",host,true)],[new(host,"198.19.20.4")],[new(host,"100.64.1.13")],
            [new(host,"169.254.169.254")],[new(host,"::1")],[new(host,"203.0.113.7")],[new(host,"10.0.0.255")]})
            Invalid(()=>SshLookup.Select(host,set,true),"never accept ambiguous, unrelated, non-private or fake DNS results");

        int size=Marshal.SizeOf<SshLookup.Header>();
        Assert(size==32&&Marshal.OffsetOf<SshLookup.Header>("Flags").ToInt64()==20,
            "Windows x64 DNS_RECORDW layout matches the SDK");
        IntPtr namePtr=Marshal.StringToHGlobalUni(host),targetPtr=Marshal.StringToHGlobalUni("destination.example.test");
        IntPtr ptr=Marshal.AllocHGlobal(size+8),second=Marshal.AllocHGlobal(size+8);
        try
        {
            var aliasRecord=new SshLookup.Header{Next=second,Name=namePtr,Type=5,Length=8,Flags=1};
            var answerRecord=new SshLookup.Header{Name=targetPtr,Type=1,Length=4,Flags=1};
            Marshal.StructureToPtr(aliasRecord,ptr,false);
            Marshal.WriteIntPtr(ptr+size,targetPtr);
            Marshal.StructureToPtr(answerRecord,second,false);
            Marshal.Copy(new byte[]{10,21,3,12},0,second+size,4);
            Assert(SshLookup.Select(host,SshLookup.ReadRecords(ptr),false)==ip,"DNS payload parsing keeps IPv4 network order");
            answerRecord.Flags=0;
            Marshal.StructureToPtr(answerRecord,second,false);
            Assert(SshLookup.Select(host,SshLookup.ReadRecords(ptr),true)==ip,
                "Windows cached A records with unset section bits still match the verified name");
            answerRecord.Length=0;
            Marshal.StructureToPtr(answerRecord,second,false);
            Invalid(()=>SshLookup.Select(host,SshLookup.ReadRecords(ptr),true),"a DNS question without data cannot become a destination");
            answerRecord.Length=4;
            answerRecord.Flags=3;
            Marshal.StructureToPtr(answerRecord,second,false);
            Invalid(()=>SshLookup.Select(host,SshLookup.ReadRecords(ptr),false),"ignore additional DNS records");
        }
        finally
        {
            foreach(var item in new[]{namePtr,targetPtr,ptr,second})Marshal.FreeHGlobal(item);
        }

        // Exercise dnsapi with a throwaway reserved name and NO_WIRE_QUERY.
        // Never send a packet or query an actual saved profile.
        var empty=SshProfile.Parse("ssh test@"+Data.Id()+".example.test");
        bool missing=false;
        try{await SshLookup.Resolve(empty,true);}catch(InvalidDataException e){missing=e.Message.Contains("缓存");}
        Assert(missing&&empty.Address=="","an empty Windows DNS cache produces a local hint without saving or granting access");
    }
}
