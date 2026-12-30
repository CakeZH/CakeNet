namespace FlowRoute;

internal sealed record SshLink(bool Active,int Count,string Issue,string Target="",int Minutes=0);
internal sealed record OrcaLink(bool Active,bool Shared,bool Ready,bool FromMac,bool ToMac,string Issue);
internal sealed record MeshPeer(string DeviceId,string Name,string Platform,string Address,bool Online,bool Expired=false);
internal sealed record WebGrant(string Id,string Origin,bool Open=false);

// Browser-safe progress only. The opaque offer ID changes with each send.
internal sealed record TransferProgress(string Id,string Phase,int Seconds,int Nodes,int Groups,int Feeds,int Added,int NewGroups,int NewFeeds)
{
    internal bool Active=>Phase is "waiting" or "sending";
    internal static TransferProgress? Read(JsonElement root)
    {
        if(!root.TryGetProperty("transfer",out var raw))return null;
        var t=raw.Deserialize<TransferProgress>(Data.Json)??throw new InvalidDataException();
        if(t.Id==null||!Regex.IsMatch(t.Id,@"\A[A-Z2-7]{26}\z")||
           t.Phase is not ("waiting" or "sending" or "done" or "declined" or "expired" or "cancelled" or "busy" or
            "unsupported" or "conflict" or "invalid" or "failed" or "unconfirmed" or "interrupted")||
           t.Seconds is <0 or >120||t.Nodes is <0 or >10000||t.Groups is <0 or >120||t.Feeds<0||t.Feeds>t.Groups||
           t.Added<0||t.Added>t.Nodes||t.NewGroups<0||t.NewGroups>t.Groups||t.NewFeeds<0||t.NewFeeds>Math.Min(t.Feeds,t.NewGroups))
            throw new InvalidDataException();
        return t;
    }
}

internal sealed record MeshSnapshot(string State,MeshPeer? Self,MeshPeer[] Peers)
{
    internal string Route {get;init;}="";
    internal string Relay {get;init;}="off";
    internal TransferProgress? Transfer {get;init;}
    internal SshLink? Ssh {get;init;}
    internal string SshPeer {get;init;}="";
    internal bool MacWaiting {get;init;}
    internal OrcaLink? Orca {get;init;}
    internal string OrcaPeer {get;init;}="";
    internal string Endpoint {get;init;}="";
    internal int Latency {get;init;}
    internal bool Connecting {get;init;}
    internal bool CanMac {get;init;}
    internal WebGrant[] LocalSites {get;init;}=[];
    internal WebGrant[] RemoteSites {get;init;}=[];
    internal bool Connected=>State=="running"&&Self is {Online:true}&&Peers is [{Online:true}];
    internal static MeshSnapshot Unavailable(string why)=>new(why,null,[]);
    internal static bool IsIdentity(string value)=>Regex.IsMatch(value,@"\A[0-9a-f]{64}\z",RegexOptions.CultureInvariant);
    internal static string Finger(string value)
    {
        if(!IsIdentity(value))throw new InvalidDataException("设备指纹无效。");
        return string.Join(" ",Enumerable.Range(0,4).Select(i=>value.Substring(i*6,6).ToUpperInvariant()));
    }
    internal static string HostAlias(string id)=>IsIdentity(id)?"cakenet-mac-"+id:throw new InvalidDataException("设备身份无效。");
    // Reserved-range recognition is for conflict detection and deny rules only.
    internal static bool IsAddress(string value)
    {
        if(!IPAddress.TryParse(value,out var ip)||ip.AddressFamily!=AddressFamily.InterNetwork||ip.ToString()!=value)return false;
        var octets=ip.GetAddressBytes();
        return octets[0]==100&&octets[1] is >=64 and <=127&&value!="100.100.100.100";
    }
    internal static bool IsInterface(Adapter nic)=>nic.Online&&nic.Kind=="vpn"&&
        (nic.Name.Contains("tailscale",StringComparison.OrdinalIgnoreCase)||nic.Description.Contains("tailscale",StringComparison.OrdinalIgnoreCase))&&
        nic.Addresses.Any(IsAddress);
    // Only used to recognize a conflicting third-party adapter.
    internal static bool OwnsAddress(Adapter nic,string local)=>IsInterface(nic)&&nic.Addresses.Contains(local)&&
        Regex.IsMatch(nic.Description,@"\ATailscale Tunnel(?: #\d+)?\z",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
    internal static MeshSnapshot Native(JsonElement root)
    {
        string self=root.GetProperty("self").GetString()??"";
        bool paired=root.GetProperty("paired").GetBoolean(),connecting=root.GetProperty("connecting").GetBoolean();
        string remote=root.GetProperty("peer").GetString()??"";
        var view=root.GetProperty("view");
        string route=view.GetProperty("route").GetString()??throw new InvalidDataException();
        string relay=root.TryGetProperty("relay",out var r)?r.GetString()??"":"off";
        if(relay is not ("off" or "standby" or "starting" or "account" or "retry" or "waiting" or "authenticating" or "connected" or "cleanup")
           ||(route=="zrok")!=(relay=="connected")||!paired&&relay!="off")throw new InvalidDataException();
        bool online=route switch{"direct" or "zrok"=>true,""=>false,_=>throw new InvalidDataException()};
        string endpoint=root.GetProperty("address").GetString()??"";
        if(!IsIdentity(self)||online&&!connecting||paired&&(!IsIdentity(remote)||remote==self||!DirectAddress.Valid(endpoint))||
            !paired&&(connecting||remote!=""||endpoint!=""))throw new InvalidDataException("设备身份已变化。");
        var pc=new MeshPeer(self,"这台电脑","Windows",Finger(self),online);
        if(!paired)return new("pair",pc,[]);
        var mac=new MeshPeer(remote,"我的 Mac","macOS",Finger(remote),online);
        var windows=root.GetProperty("windows").EnumerateArray().Select(x=>x.GetString()).ToHashSet();
        WebGrant[] Sites(string kind)
        {
            var result=new List<WebGrant>();
            foreach(var item in view.GetProperty(kind).EnumerateArray())
            {
                if(item.GetProperty("kind").GetString()!="web")continue;
                string id=item.GetProperty("id").GetString()??"";
                string origin=item.GetProperty("origin").GetString()??"";
                if(!Regex.IsMatch(id,@"\A[A-Z2-7]{26,64}\z")||result.Count>=12||result.Any(s=>s.Id==id))throw new InvalidDataException();
                if(!IntranetSite.Try(origin,out var site)||site.Origin!=origin)continue;
                result.Add(new(id,origin,kind=="remote"&&windows.Contains(id)));
            }
            return [..result];
        }
        var ssh=root.TryGetProperty("ssh",out var a)?a.Deserialize<SshLink>(Data.Json):null;
        var orca=root.TryGetProperty("orca",out var b)?b.Deserialize<OrcaLink>(Data.Json):null;
        if(ssh?.Count is <0 or >SshRoute.MaxConnections)throw new InvalidDataException();
        return new("running",pc,[mac]){
            Route=route,Relay=relay,
            Transfer=TransferProgress.Read(root),Connecting=connecting,Endpoint=endpoint,Latency=online?Math.Clamp(view.GetProperty("ms").GetInt32(),1,99999):0,
            MacWaiting=root.GetProperty("macWaiting").GetBoolean(),
            Ssh=ssh is {Active:true}&&!online?ssh with{Issue="reconnecting",Count=0}:ssh,SshPeer=ssh?.Active==true?remote:"",
            Orca=orca is {Active:true}&&!online?orca with{Issue="reconnecting",FromMac=false,ToMac=false}:orca,OrcaPeer=orca?.Active==true?remote:"",
            LocalSites=Sites("local"),RemoteSites=online?Sites("remote"):[],
            CanMac=online&&view.GetProperty("remote").EnumerateArray().Any(i=>i.GetProperty("kind").GetString()=="mac")};
    }
}
internal sealed record MeshPing(string Kind,int? Ms);
internal interface IMeshClient
{
    Task<MeshSnapshot> Read();
    Task<MeshPing> Ping(string key);
}
internal sealed record MeshItem(string Key,string Name,string Platform,string Ip,bool Online,bool Routed)
{
    public bool SshTarget {get;init;}
    public bool OrcaTarget {get;init;}
}
internal sealed record MeshPage(string State,string Session,MeshItem? Self,MeshItem[] Items)
{
    public string Route {get;init;}="";
    public string Relay {get;init;}="off";
    public TransferProgress? Transfer {get;init;}
    public MacView? Mac {get;init;}
    public string SshUplink {get;init;}="";
    public SshProfileView? SavedSsh {get;init;}
    public SshLink? Ssh {get;init;}
    public OrcaLink? Orca {get;init;}
    public bool Embedded=>true;
    public bool Running {get;init;}
    public bool WasSaved {get;init;}
    public bool Connecting {get;init;}
    public bool CanMac {get;init;}
    public string Endpoint {get;init;}="";
    public int Latency {get;init;}
    public WebGrant[] LocalSites {get;init;}=[];
    public WebGrant[] RemoteSites {get;init;}=[];
}

// The WebView sees a fresh, short-lived selection key, never the device
// certificate. Re-read identity and service ID before each sensitive action.
internal sealed class MeshManager(IMeshClient client)
{
    private string session="",peerKey="";
    private MeshSnapshot last=MeshSnapshot.Unavailable("unknown");
    internal bool Matches(string key)=>key!=""&&key==session;
    internal void Clear(){session=peerKey="";last=MeshSnapshot.Unavailable("unknown");}
    internal async Task<MeshPage> Load()
    {
        Clear();last=await client.Read();
        session=Data.Id();peerKey=Data.Id();
        MeshItem Project(MeshPeer p,bool self)=>new(self?Data.Id():peerKey,p.Name,p.Platform,p.Address,p.Online,!self&&last.Connected){
            SshTarget=!self&&last.Connected&&p.DeviceId==last.SshPeer,
            OrcaTarget=!self&&last.Connected&&p.DeviceId==last.OrcaPeer};
        return new(last.State,session,last.Self==null?null:Project(last.Self,true),last.Peers.Select(p=>Project(p,false)).ToArray()){
            Transfer=last.Transfer,Ssh=last.Ssh,Orca=last.Orca,Endpoint=last.Endpoint,Latency=last.Latency,Connecting=last.Connecting,CanMac=last.CanMac,Route=last.Route,Relay=last.Relay,
            LocalSites=last.LocalSites,RemoteSites=last.RemoteSites};
    }
    internal async Task<MeshPeer> Verify(string key)
    {
        if(key==""||key!=peerKey||!last.Connected)throw Changed();
        var now=await client.Read();
        if(!now.Connected||now.Self!=last.Self||now.Peers[0]!=last.Peers[0]||now.Endpoint!=last.Endpoint||key!=peerKey)throw Changed();
        return now.Peers[0];
    }
    internal async Task<MeshPing> Test(string key)
    {
        var peer=await Verify(key);
        try{return await client.Ping(peer.DeviceId);}
        catch{return new("timeout",null);}
    }
    private static InvalidOperationException Changed()=>new("设备状态或配对关系已变化，请刷新后重新选择。");
}
