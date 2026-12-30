using System.Security.Cryptography;

namespace FlowRoute;

// A saved command describes an SSH destination, never a shell script or an
// authorization. Only these typed fields may be reconstructed on the Mac.
internal sealed record SshProfile(string Key,string Host,string Login,string Flags,string Address)
{
    private static InvalidDataException Bad()=>new("请粘贴一条 ssh 用户名@服务器 命令。仅支持 -C、-A、-X、-Y 和默认端口 22，不能包含密码、脚本或其他选项。");
    public override string ToString()=>"SSH profile";
    internal static string CheckHost(string value)
    {
        if(SshRoute.IsHost(value))return value;
        if(value is not {Length:>=3 and <=253}||!value.Contains('.')||value.EndsWith('.')||
            value.Any(c=>!char.IsAsciiLetterOrDigit(c)&&c!='.'&&c!='-')||
            !value.Split('.')[^1].Any(char.IsAsciiLetter)||IPAddress.TryParse(value,out _))throw Bad();
        string host=Targets.Domain(value);
        if(host.EndsWith(".localhost",StringComparison.Ordinal)||host.EndsWith(".local",StringComparison.Ordinal)||
            host.EndsWith(".arpa",StringComparison.Ordinal)||host.EndsWith(".onion",StringComparison.Ordinal))throw Bad();
        return host;
    }
    internal SshProfile Checked()
    {
        if(!Guid.TryParseExact(Key,"N",out _)||string.IsNullOrEmpty(Login)||string.IsNullOrEmpty(Host)||
            Flags is not {Length:<=4}||Flags.Any(c=>!"CAXY".Contains(c))||Flags.Distinct().Count()!=Flags.Length||
            Address==null||Host!=CheckHost(Host)||Login!=SshCommand.User(Login)||
            Address!=""&&!SshRoute.IsHost(Address)||SshRoute.IsHost(Host)&&Address!=Host)throw Bad();
        return this;
    }
    internal static SshProfile Parse(string raw)
    {
        if(raw is not {Length:>0 and <=512}||raw.Any(c=>c<' '||c>'~'))throw Bad();
        var words=raw.Split(' ',StringSplitOptions.RemoveEmptyEntries);
        if(words.Length is <2 or >6||words[0]!="ssh")throw Bad();
        var flags="";
        foreach(var word in words[1..^1])
        {
            if(word.Length<2||word[0]!='-')throw Bad();
            flags+=word[1..];
        }
        var dest=words[^1].Split('@');
        if(dest.Length!=2)throw Bad();
        string host=CheckHost(dest[1]);
        return new SshProfile(Data.Id(),host,dest[0],flags,SshRoute.IsHost(host)?host:"").Checked();
    }
    internal string Original()
    {
        Checked();
        return "ssh "+(Flags.Length>0?"-"+Flags+" ":"")+Login+"@"+Host;
    }
    internal bool Forwards=>Flags.Any(c=>c is 'A' or 'X' or 'Y');
    internal SshProfile ForSession(bool forwarding)
    {
        Checked();
        if(Address=="")throw new InvalidOperationException("请先获取服务器的内网地址。");
        return forwarding?this:this with{Flags=Flags.Contains('C')?"C":""};
    }
    internal SshProfile Pin(string ip)
    {
        Checked();
        return (this with{Key=Data.Id(),Address=SshRoute.Check(ip)}).Checked();
    }
    internal SshProfileView View()
    {
        Checked();
        // Do not send the account, hostname or usable IP to the browser.
        return new(Key,Flags,Address==""?"":SshCommand.Mask(Address),!SshRoute.IsHost(Host));
    }
}

internal sealed record SshProfileView(string Key,string Flags,string Mask,bool Domain,bool Broken=false);

internal static class SshProfiles
{
    internal static string Location=>Data.FileName("ssh-profile.dpapi");
    private static readonly byte[] Purpose="CakeNet.SSH.Profile.v1"u8.ToArray();
    private static InvalidDataException Unreadable()=>new("无法解密保存的 SSH 命令。请在原 Windows 账户下使用，或删除后重新添加。");
    internal static SshProfile? Read()
    {
        byte[]? clear=null;
        try
        {
            using var input=new FileStream(Location,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(input.Length is <16 or >8192)throw Unreadable();
            byte[] bytes=new byte[input.Length];
            input.ReadExactly(bytes);
            clear=ProtectedData.Unprotect(bytes,Purpose,DataProtectionScope.CurrentUser);
            return (JsonSerializer.Deserialize<SshProfile>(clear,Data.Json)??throw Unreadable()).Checked();
        }
        catch(FileNotFoundException){return null;}
        catch(DirectoryNotFoundException){return null;}
        catch{throw Unreadable();}
        finally{if(clear!=null)CryptographicOperations.ZeroMemory(clear);}
    }
    internal static SshProfileView? View()
    {
        try{return Read()?.View();}
        catch(InvalidDataException){return new("","","",false,true);}
    }
    internal static SshProfile Get(string key)
    {
        if(Read() is not { } p||p.Key!=key)throw new InvalidOperationException("SSH 命令已变化，请刷新后重试。");
        return p;
    }
    internal static void Save(SshProfile profile,string? previousKey=null)
    {
        profile.Checked();
        if(previousKey!=null)Get(previousKey);
        Directory.CreateDirectory(Data.Folder);
        string tmp=Location+"."+Data.Id()+".tmp";
        var plain=JsonSerializer.SerializeToUtf8Bytes(profile,Data.Json);
        try
        {
            var encrypted=ProtectedData.Protect(plain,Purpose,DataProtectionScope.CurrentUser);
            using(var output=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            {
                output.Write(encrypted);
                output.Flush(true);
            }
            File.Move(tmp,Location,previousKey!=null);
        }
        catch{throw new InvalidOperationException("未能保存 SSH 命令。请检查当前账户和文件状态。");}
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            try{File.Delete(tmp);}catch{}
        }
    }
    internal static void Forget(string key)
    {
        if(View() is not { } old||old.Key!=key)throw new InvalidOperationException("SSH 命令已变化，请刷新后重试。");
        File.Delete(Location);
    }
}
