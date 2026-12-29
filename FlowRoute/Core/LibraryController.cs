namespace FlowRoute;

internal sealed partial class Controller
{
    private readonly Catalog library=new();
    private byte[]? runningBytes;
    private CancellationTokenSource? cancelFeeds;
    private string fetching="",feedResult="";
    private int feedSerial;
    private long lastSchedule;
    private bool shuttingDown;
    internal Catalog Library=>library;
    internal byte[] SelectedBytes(string? requested=null)
    {
        var id=requested??Preferences.Source;
        if(library.Book.Items.Any(n=>n.Id==id))return library.Resolve(id);
        return (Preferences with{Source=id}).ReadSource();
    }
    private bool NodePending()
    {
        if(runningBytes==null||!Active||Preferences.Source=="current")return false;
        if(!library.Book.Items.Any(n=>n.Id==Preferences.Source))return false;
        return !runningBytes.AsSpan().SequenceEqual(library.Resolve(Preferences.Source));
    }
    internal async Task SelectNode(string id)
    {
        if(Active||Opening)throw new InvalidOperationException("请先关闭代理再切换节点。");
        var path=library.Targets.FirstOrDefault(n=>n.Id==id)?.Path??throw new InvalidOperationException("请选择已导入的节点。");
        if(TunnelPlan.Unsupported(path) is string reason)throw new InvalidOperationException("首跳"+reason+"，请换个节点。");
        var prefs=Preferences with {Source=id,Mode="internal"};
        await Engine.Check(SelectedBytes(id),prefs.InternalPort);
        prefs.Save();Preferences=prefs;
    }
    internal async Task<string> CheckNode(string id)
    {
        var bytes=SelectedBytes(id);
        await Engine.Check(bytes,Preferences.InternalPort);
        return Profiles.Summary(bytes);
    }
    internal async Task<Change> ImportV2(string? file)
    {
        if(Device)throw new InvalidOperationException("请先关闭代理，再导入节点。");
        if(cancelFeeds!=null)throw new InvalidOperationException("请先等待订阅更新完成。");
        string source=file??V2Database.FromConfig(Preferences.FilePath);
        var snapshot=await Task.Run(()=>V2Database.Read(source));
        await NodeCodec.Validate(snapshot.Groups.SelectMany(g=>g.Nodes));
        if(shuttingDown)throw new OperationCanceledException();
        return library.ImportV2(snapshot);
    }
    internal object FeedStatus()=>new {active=cancelFeeds!=null,fetching,message=feedResult,serial=feedSerial,revision=library.Revision};
    internal void BeginRefresh(string? id,bool manual)
    {
        if(Opening||Held||Active&&!Ready)throw new InvalidOperationException("请先等待代理就绪或关闭代理。");
        if(Testing)throw new InvalidOperationException("请先完成或取消延迟测试。");
        if(cancelFeeds!=null)throw new InvalidOperationException("已有订阅正在更新。");
        if(shuttingDown)return;
        long now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var groups=library.Book.Groups.Where(g=>g.Enabled&&g.Url!=""&&(id==null||id==g.Id)&&
            (manual||g.Hours>0&&now-(g.Attempt??0)>=g.Hours*3600)).Select(g=>g.Id).ToList();
        if(groups.Count==0)
        {
            if(manual)throw new InvalidOperationException("没有可更新的已启用订阅。");
            return;
        }
        cancelFeeds=new CancellationTokenSource();
        _=Refresh(groups,manual,cancelFeeds);
    }
    internal void CancelRefresh()=>cancelFeeds?.Cancel();
    private void PollFeeds()
    {
        long now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if(shuttingDown||Testing||Opening||Held||Active&&!Ready||cancelFeeds!=null||now-lastSchedule<60)return;
        lastSchedule=now;
        if(library.Book.Groups.Any(g=>g.Hours>0))BeginRefresh(null,false);
    }
    private async Task Refresh(List<string> groups,bool manual,CancellationTokenSource stop)
    {
        int ok=0,fail=0,review=0;feedResult="";
        try
        {
            foreach(string id in groups)
            {
                stop.Token.ThrowIfCancellationRequested();
                var group=library.Book.Groups.Find(g=>g.Id==id);
                if(group==null||!group.Enabled||group.Url=="")continue;
                library.DiscardReview(id);
                fetching=id;
                try
                {
                    if(group.Route=="provider"&&!Ready)throw new InvalidOperationException("此订阅只允许通过代理更新，请先开启代理。");
                    if(Active&&!Ready)throw new InvalidOperationException("代理暂不可用，已暂停订阅更新。");
                    using var client=SubscriptionClient.Create(Ready?"route":group.Route,ProxySettings.Read(),new("unavailable"));
                    var download=await SubscriptionClient.Fetch(client,group,stop.Token);
                    await NodeCodec.Validate(download.Parsed.Items,stop.Token);
                    stop.Token.ThrowIfCancellationRequested();
                    if(shuttingDown)return;
                    if(library.Book.Groups.Find(g=>g.Id==id)!=group)
                    {
                        fail++;feedResult="分组已经修改，本次更新已跳过。";continue;
                    }
                    if(manual&&library.StageIfNeeded(id,download))
                    {
                        review++;feedResult="节点数明显减少或部分记录无法识别，原节点已保留。请核对变化。";continue;
                    }
                    var result=library.Replace(id,download,Preferences.Source,false);
                    feedResult=result.Message;ok++;
                }
                catch(OperationCanceledException) when(stop.IsCancellationRequested){throw;}
                catch(Exception err)
                {
                    if(shuttingDown)return;
                    fail++;
                    feedResult=err is InvalidDataException or InvalidOperationException?err.Message:"更新失败，原节点已保留。";
                    if(library.Book.Groups.Find(g=>g.Id==id)==group)library.MarkFailure(id,feedResult);
                }
            }
            if(groups.Count>1)feedResult=$"已更新 {ok} 个订阅，待确认 {review} 个，失败 {fail} 个。";
        }
        catch(OperationCanceledException){feedResult="已取消，未完成的分组保持原样。";}
        catch{feedResult="订阅更新未完成，无法保存节点库。";}
        finally
        {
            stop.Dispose();cancelFeeds=null;fetching="";feedSerial++;
        }
    }
}
