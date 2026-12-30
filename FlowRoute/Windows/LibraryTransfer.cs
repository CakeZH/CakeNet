using System.Security.Cryptography;
namespace FlowRoute;

// Serialized only after the native confirmation. The packet never crosses
// WebView2, command-line arguments, a shared file or the status channel.
internal sealed class LibraryBroker
{
    private readonly CancellationTokenSource lifetime=new(TimeSpan.FromSeconds(220));
    private readonly SshPipes ipc;
    private readonly byte[] packet;
    private int taken;
    internal Task Completion {get;}
    internal string Ticket=>ipc.Ticket;
    internal int Size=>packet.Length;
    internal int Nodes {get;}
    internal int Groups {get;}
    internal int Feeds {get;}
    internal object Offer=>new{nodes=Nodes,groups=Groups,feeds=Feeds,size=Size};
    internal bool Active=>!lifetime.IsCancellationRequested;
    internal void Cancel()=>lifetime.Cancel();
    internal static byte[] Encode(LibraryData data)
    {
        if(data.Version!=2||data.Groups.Count>120||data.Items.Count>Catalog.MaxNodes||
           data.Groups.Count+data.Items.Count==0)
            throw new InvalidOperationException("没有可发送的节点或分组，请先导入到 CakeNet。");
        var groups=data.Groups.Select(g=>new{
            g.Id,g.Name,g.Url,g.Agent,g.Previous,g.Next,disabled=!g.Enabled,viaNode=g.Route=="provider"});
        var nodes=data.Items.Select(n=>{
            var s=n.Spec.Checked();
            return new{n.Id,n.Group,n.Name,n.Alias,n.Favorite,
                spec=new{s.Protocol,s.Host,s.Port,s.Secret,s.User,s.Network,s.Security,s.Sni,s.HeaderHost,s.Path,
                    s.Flow,s.Cipher,s.Alpn,s.Fp,s.PublicKey,s.ShortId,s.Mode,s.Header,s.Spider,s.Encryption,s.Authority}};
        });
        byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(new{version=1,groups,nodes},JsonSerializerOptions.Web);
        if(bytes.Length<=32*1024*1024)return bytes;
        CryptographicOperations.ZeroMemory(bytes);
        throw new InvalidOperationException("节点库超过本次传送的大小限制。");
    }
    internal LibraryBroker(int pid,LibraryData data)
    {
        Nodes=data.Items.Count;Groups=data.Groups.Count;Feeds=data.Groups.Count(g=>g.Url!="");
        packet=Encode(data);
        try
        {
            ipc=new SshPipes(pid,lifetime,WriteOnce);
            Completion=Cleanup();
        }
        catch{CryptographicOperations.ZeroMemory(packet);lifetime.Cancel();throw;}
    }
    private async Task Cleanup()
    {
        try{await ipc.Completion.ConfigureAwait(false);}
        finally{CryptographicOperations.ZeroMemory(packet);}
    }
    private async Task WriteOnce(Stream pipe,CancellationToken ct)
    {
        if(ct.IsCancellationRequested||Interlocked.Exchange(ref taken,1)!=0)return;
        try{await pipe.WriteAsync(packet,ct).ConfigureAwait(false);}
        finally{CryptographicOperations.ZeroMemory(packet);}
    }
}

internal sealed partial class NativeLink
{
    private volatile LibraryBroker? libraryOffer;
    internal async Task SendLibrary(MeshPeer peer,LibraryData book)
    {
        var q=Request("librarySend",peer.DeviceId,true);
        if(peer.Platform!="macOS"||libraryOffer is {Active:true}||last.Transfer?.Active==true)
            throw new InvalidOperationException("请先等待上一次发送结束。");
        LibraryBroker? current=null;
        try
        {
            await Run(w=>{
                current=new LibraryBroker(w.Id,book);
                libraryOffer=current;
                return w.Call(new{op=q.Op,self=q.Self,peer=q.Peer,enable=true,broker=current.Ticket,library=current.Offer});
            });
        }
        catch{current?.Cancel();throw;}
    }
    internal async Task CancelLibrary(string id)
    {
        if(id==""||last.Self==null||last.Peers is not [var peer]||last.Transfer is not {Phase:"waiting"} sent||sent.Id!=id)
            throw new InvalidOperationException("传送状态已有变化，请刷新设备页面。");
        await Run(w=>w.Call(new{op="libraryCancel",self=last.Self.DeviceId,peer=peer.DeviceId,id}));
        libraryOffer?.Cancel();
    }
}
