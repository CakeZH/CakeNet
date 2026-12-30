namespace FlowRoute;

// This is the entire trusted projection of the CLI's JSON. Keys, accounts, relay
// addresses, login URLs and other users' records are discarded before presentation.
internal sealed record SshLink(bool Active,int Count,string Issue,string Target="",int Minutes=0);
internal sealed record OrcaLink(bool Active,bool Shared,bool Ready,bool FromMac,bool ToMac,string Issue);
internal sealed record MeshPeer(string DeviceId,string Name,string Platform,string Address,bool Online,bool CanSend);
internal sealed record MeshSnapshot(string State,long User,MeshPeer? Self,MeshPeer[] Peers,bool UsesExit=false,bool Warning=false)
{
    internal SshLink? Ssh {get;init;}
    internal string SshPeer {get;init;}="";
    internal OrcaLink? Orca {get;init;}
    internal string OrcaPeer {get;init;}="";
    internal bool CanLogin {get;init;}
    internal bool CanReceive {get;init;}
    internal int Remaining {get;init;}
    internal int Waiting {get;init;}
    internal bool Connected=>State=="running"&&Self is {Online:true}&&User>0;
    internal static MeshSnapshot Unavailable(string why)=>new(why,0,null,[]);
    internal static bool IsAddress(string value)
    {
        if(!IPAddress.TryParse(value,out var ip)||ip.AddressFamily!=AddressFamily.InterNetwork||ip.ToString()!=value)return false;
        var octets=ip.GetAddressBytes();
        return octets[0]==100&&octets[1] is >=64 and <=127&&value!="100.100.100.100";
    }
    internal static string Address(string value)=>IsAddress(value)?value:throw new InvalidDataException("请从设备列表选择有效地址。");
    internal static bool IsInterface(Adapter nic)=>nic.Online&&nic.Kind=="vpn"&&
        (nic.Name.Contains("tailscale",StringComparison.OrdinalIgnoreCase)||nic.Description.Contains("tailscale",StringComparison.OrdinalIgnoreCase))&&
        nic.Addresses.Any(IsAddress);
    // Blocking a second tunnel is deliberately conservative. Contacting a device
    // additionally requires the official adapter description and the local IP.
    internal static bool OwnsAddress(Adapter nic,string local)=>IsInterface(nic)&&nic.Addresses.Contains(local)&&
        Regex.IsMatch(nic.Description,@"\ATailscale Tunnel(?: #\d+)?\z",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
    internal static bool HasRoute(string local,string target)
    {
        if(!IsAddress(local)||!IsAddress(target)||local==target)return false;
        try
        {
            int best=Routes.BestIndex(IPAddress.Parse(target));
            return best>0&&Networks.Adapters().Any(n=>n.Index==best&&OwnsAddress(n,local));
        }
        catch{return false;}
    }
    private static JsonElement Get(JsonElement obj,string key)=>obj.ValueKind==JsonValueKind.Object&&obj.TryGetProperty(key,out var value)?value:default;
    private static string Text(JsonElement obj,string key)=>Get(obj,key) is {ValueKind:JsonValueKind.String} v?v.GetString()??"":"";
    private static long Number(JsonElement obj,string key)=>Get(obj,key) is {ValueKind:JsonValueKind.Number} n&&n.TryGetInt64(out var i)?i:0;
    private static bool Yes(JsonElement obj,string key)=>Get(obj,key).ValueKind==JsonValueKind.True;
    private static bool HasAny(JsonElement obj,string key)=>Get(obj,key) is {ValueKind:JsonValueKind.Array} v&&v.GetArrayLength()>0;
    private static MeshPeer? Device(JsonElement item,bool self)
    {
        string id=Text(item,"ID");
        if(!Regex.IsMatch(id,@"\A[A-Za-z0-9_-]{1,128}\z")||Get(item,"TailscaleIPs") is not {ValueKind:JsonValueKind.Array} ips)return null;
        var addresses=ips.EnumerateArray().Where(e=>e.ValueKind==JsonValueKind.String)
            .Select(e=>e.GetString()!).Where(IsAddress).Distinct().ToArray();
        if(addresses.Length!=1)return null;
        string platform=Text(item,"OS").ToLowerInvariant() switch{
            "windows"=>"Windows","linux"=>"Linux","macos" or "darwin"=>"macOS","ios"=>"iOS","android"=>"Android",
            "freebsd"=>"FreeBSD",_=>"其他设备"
        };
        var name=new string(Text(item,"HostName").Where(c=>char.IsLetterOrDigit(c)||" .-_()".Contains(c)).Take(60).ToArray()).Trim();
        if(name=="")name=platform;
        bool online=Yes(item,"Online")&&!Yes(item,"Expired");
        if(DateTimeOffset.TryParse(Text(item,"KeyExpiry"),CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,out var expiry)&&
            expiry.Year>1&&expiry<=DateTimeOffset.UtcNow)online=false;
        bool canDrop=!self&&online&&Number(item,"TaildropTarget")==1&&Text(item,"NoFileSharingReason")=="";
        return new(id,name,platform,addresses[0],online,canDrop);
    }
    private static (SshLink? Link,string Id) ReadSsh(JsonElement root,MeshPeer self,List<MeshPeer> peers)
    {
        var s=Get(root,"ssh");
        if(s.ValueKind!=JsonValueKind.Object)return (null,"");
        var reason=Text(s,"issue");
        if(!Yes(s,"active"))
            return (new(false,0,reason is "closed" or "offline" or "expired"?reason:"interrupted"),"");
        var mac=peers.SingleOrDefault(p=>p.DeviceId==Text(s,"peer")&&p.Address==Text(s,"address")&&p.Online&&p.Platform=="macOS");
        long count=Number(s,"connections");
        if(mac==null||!self.Online||self.DeviceId!=Text(s,"self")||count is <0 or >SshRoute.MaxConnections)
            return (new(false,0,"offline"),"");
        return (new(true,(int)count,reason is "local" or "server"?reason:""),mac.DeviceId);
    }
    private static (OrcaLink? Link,string Id) ReadOrca(JsonElement root,MeshPeer self,List<MeshPeer> peers)
    {
        var o=Get(root,"orca");
        if(o.ValueKind!=JsonValueKind.Object)return (null,"");
        string issue=Text(o,"issue");
        if(!Yes(o,"active"))
            return (new(false,false,false,false,false,issue is "closed" or "offline" or "disabled" or "interrupted"?issue:"interrupted"),"");
        var target=peers.SingleOrDefault(p=>p.DeviceId==Text(o,"peer")&&p.Address==Text(o,"address")&&p.Online&&p.Platform=="macOS");
        if(target==null||!self.Online||self.DeviceId!=Text(o,"self"))
            return (new(false,false,false,false,false,"offline"),"");
        bool shared=Yes(o,"share");
        return (new(true,shared,shared&&Yes(o,"ready"),shared&&Number(o,"inbound") is >0 and <=64,
            Number(o,"outbound") is >0 and <=64,issue is "mac" or "local" or "upgrade"?issue:""),target.DeviceId);
    }
    internal static MeshSnapshot Parse(byte[] data,bool fromBuiltIn=false)
    {
        try
        {
            using var document=JsonDocument.Parse(data,new(){MaxDepth=52});
            var root=document.RootElement;
            string state=Text(root,"BackendState") switch{
                "Running"=>"running","Stopped"=>"stopped","NeedsLogin"=>"login","NeedsMachineAuth"=>"approval",
                "Starting"=>"starting","NoState"=>"starting",_=>"unavailable"
            };
            if(state=="login"&&Yes(root,"authBlocked"))return Unavailable("blocked-login");
            var current=Get(root,"Self");
            var self=Device(current,true);
            long owner=Number(current,"UserID");
            bool exit=Get(root,"ExitNodeStatus").ValueKind==JsonValueKind.Object;
            bool warning=HasAny(root,"Health");
            if(state!="running")return new(state,owner,self,[],exit,warning){CanLogin=Yes(root,"canLogin")};
            if(self==null||owner<=0||HasAny(current,"Tags"))return new("restricted",owner,null,[],exit,true);
            List<MeshPeer> peers=[];
            if(Get(root,"Peer") is {ValueKind:JsonValueKind.Object} map)
            {
                foreach(var entry in map.EnumerateObject())
                {
                    var item=entry.Value;
                    if(Number(item,"UserID")!=owner||!Yes(item,"InNetworkMap")||Number(item,"AltSharerUserID")!=0||
                        Yes(item,"ShareeNode")||HasAny(item,"Tags"))continue;
                    var peer=Device(item,false);
                    if(peer==null||peer.DeviceId==self.DeviceId||peer.Address==self.Address)continue;
                    peers.Add(peer);
                }
            }
            if(peers.DistinctBy(p=>p.DeviceId).Count()!=peers.Count||peers.DistinctBy(p=>p.Address).Count()!=peers.Count)
                return new("restricted",owner,null,[],exit,true);
            var ssh=fromBuiltIn?ReadSsh(root,self,peers):(Link:(SshLink?)null,Id:"");
            var orca=fromBuiltIn?ReadOrca(root,self,peers):(Link:(OrcaLink?)null,Id:"");
            return new(state,owner,self,peers.OrderByDescending(p=>p.Online).ThenBy(p=>p.Name).ToArray(),exit,warning){
                Ssh=ssh.Link,SshPeer=ssh.Id,Orca=orca.Link,OrcaPeer=orca.Id,CanReceive=Yes(root,"canReceive"),Remaining=(int)Math.Clamp(Number(root,"seconds"),0,600), Waiting=(int)Math.Clamp(Number(root,"waiting"),0,999999)};
        }
        finally{System.Security.Cryptography.CryptographicOperations.ZeroMemory(data);}
    }
}

internal sealed record MeshPing(string Kind,int? Ms)
{
    internal static MeshPing Parse(byte[] bytes,string expected)
    {
        MeshSnapshot.Address(expected);
        MeshPing result=new("timeout",null);
        foreach(string line in Encoding.UTF8.GetString(bytes).Split('\n'))
        {
            int offset=line.LastIndexOf(" ("+expected+") via ",StringComparison.Ordinal);
            if(!line.StartsWith("pong from ",StringComparison.Ordinal)||offset<0)continue;
            var match=Regex.Match(line[(offset+expected.Length+8)..].Trim(),@"\A([^\s]+) in ([0-9]{1,8}(?:\.[0-9]{1,8})?)(ms|µs|us|s|ns)\z",
                RegexOptions.CultureInvariant|RegexOptions.NonBacktracking);
            if(!match.Success)continue;
            string path=match.Groups[1].Value;
            var kind=path.StartsWith("DERP(")||path.StartsWith("peer-relay(")?"relay":
                IPEndPoint.TryParse(path,out var address)&&address.Port!=0?"direct":"reachable";
            double v=double.Parse(match.Groups[2].Value,CultureInfo.InvariantCulture);
            double factor=match.Groups[3].Value switch{"s"=>1000,"µs" or "us"=>.001,"ns"=>.000001,_=>1};
            result=new(kind,(int)Math.Clamp(Math.Round(v*factor),1,99999));
            if(kind=="direct")break;
        }
        return result;
    }
}

internal interface IMeshClient
{
    Task<MeshSnapshot> Read();
    Task Toggle(bool connect);
    Task<MeshPing> Ping(string ip);
    Task Send(string ip,string name,Stream source,IProgress<long> progress,CancellationToken cancel);
}

internal sealed record MeshItem(string Key,string Name,string Platform,string Ip,bool Online,bool Routed,bool CanSend)
{
    public bool SshTarget {get;init;}
    public bool OrcaTarget {get;init;}
}
internal sealed record MeshPage(string State,string Session,MeshItem? Self,MeshItem[] Items,bool UsesExit,bool Warning)
{
    public SshProfileView? SavedSsh {get;init;}
    public SshLink? Ssh {get;init;}
    public OrcaLink? Orca {get;init;}
    public bool Embedded {get;init;}
    public bool Installed {get;init;}
    public bool Running {get;init;}
    public bool WasSaved {get;init;}
    public bool CanLogin {get;init;}
    public bool CanReceive {get;init;}
    public int Remaining {get;init;}
    public int Waiting {get;init;}
}

// Device IDs and account IDs never cross the web bridge. A UI key belongs to one
// view. Fresh local status must reproduce the same owner, device and destination.
internal sealed class MeshManager(IMeshClient client,Func<string,string,bool> routed)
{
    private readonly Dictionary<string,MeshPeer> visible=[];
    private string session="",selfKey="";
    private MeshSnapshot last=MeshSnapshot.Unavailable("unknown");
    internal bool Matches(string key)=>key.Length!=0&&key==session;
    internal void Clear(){visible.Clear();session=selfKey="";last=MeshSnapshot.Unavailable("unknown");}
    internal async Task<MeshPage> Load()
    {
        Clear();last=await client.Read();
        session=Data.Id();
        MeshItem Project(MeshPeer p,bool self)
        {
            var key=Data.Id();
            if(!self)visible.Add(key,p);else selfKey=key;
            bool ok=!self&&last.Connected&&p.Online&&routed(last.Self!.Address,p.Address);
            return new(key,p.Name,p.Platform,p.Address,p.Online,ok,ok&&p.CanSend){
                SshTarget=ok&&last.Ssh?.Active==true&&p.DeviceId==last.SshPeer,
                OrcaTarget=ok&&last.Orca?.Active==true&&p.DeviceId==last.OrcaPeer};
        }
        var self=last.State=="running"&&last.Self!=null?Project(last.Self,true):null;
        return new(last.State,session,self,last.Peers.Select(p=>Project(p,false)).ToArray(),last.UsesExit,last.Warning){
            Ssh=last.Ssh,Orca=last.Orca,CanLogin=last.CanLogin,CanReceive=last.CanReceive,Remaining=last.Remaining,Waiting=last.Waiting};
    }
    internal async Task Change(string expected,bool connect)
    {
        string state=connect?"stopped":"running";
        if(expected==""||session!=expected||last.State!=state)throw Changed();
        var now=await client.Read();
        if(now.State!=state||last.User!=now.User||last.Self?.DeviceId!=now.Self?.DeviceId||
            last.Self?.Address!=now.Self?.Address||last.UsesExit!=now.UsesExit)throw Changed();
        Clear();
        try{await client.Toggle(connect);}
        catch{throw new InvalidOperationException("Tailscale 没有确认切换。请在官方客户端检查登录状态或组织策略，再刷新。");}
    }
    internal async Task<MeshPeer> Verify(string key,bool forDrop=false)
    {
        if(!visible.TryGetValue(key,out var original)||!last.Connected||!original.Online)throw Changed();
        var now=await client.Read();
        var peer=now.Peers.SingleOrDefault(p=>p.DeviceId==original.DeviceId);
        if(!now.Connected||last.Self?.DeviceId!=now.Self?.DeviceId||last.Self?.Address!=now.Self?.Address||
            last.User!=now.User||last.UsesExit!=now.UsesExit||peer==null||!peer.Online||peer.Address!=original.Address||peer.Name!=original.Name||
            peer.Platform!=original.Platform)throw Changed();
        if(!routed(now.Self!.Address,peer.Address))
            throw new InvalidOperationException("通往这台设备的路径未指向 Tailscale。请检查其他 VPN，刷新后再试。");
        if(forDrop&&(!original.CanSend||!peer.CanSend))throw new InvalidOperationException("此设备当前不能接收 Taildrop 文件。");
        return peer;
    }
    internal async Task<string> CopyAddress(string key)
    {
        if(string.IsNullOrEmpty(key))throw Changed();
        if(key!=selfKey)return (await Verify(key)).Address;
        var now=await client.Read();
        if(!last.Connected||!now.Connected||last.User!=now.User||last.Self!.DeviceId!=now.Self!.DeviceId||
            last.Self.Address!=now.Self.Address)throw Changed();
        return now.Self.Address;
    }
    internal async Task<MeshPing> Test(string key)
    {
        var peer=await Verify(key);
        try{return await client.Ping(peer.Address);}
        catch{return new("timeout",null);}
    }
    internal async Task Send(string key,string name,Stream stream,IProgress<long> progress,CancellationToken token)
    {
        var peer=await Verify(key,true);
        token.ThrowIfCancellationRequested();
        await client.Send(peer.Address,name,stream,progress,token);
    }
    private static InvalidOperationException Changed()=>new("设备状态、地址或登录账户已变化。请刷新后重新选择。");
}
