using System.Security.Cryptography;
using System.Text.Json.Nodes;
namespace FlowRoute;

internal sealed record NodeGroup(string Id,string Name,string Url="",string Agent="",bool Enabled=true,int Hours=0,string Route="system",
    string Previous="",string Next="",string ImportId="",long? Updated=null,long? Attempt=null,string Error="",PlanUsage? Usage=null,int Skipped=0);
internal sealed record LibraryNode(string Id,string Name,NodeSpec Spec,string Group="",string SourceKey="",bool Favorite=false,string Alias="")
{
    [System.Text.Json.Serialization.JsonIgnore] internal string Title=>Alias!=""?Alias:Name;
}
internal sealed record LibraryData(List<NodeGroup> Groups,List<LibraryNode> Items,int Version=2);
// Immutable connection parameters. A title, star, or color change does not affect a measurement.
internal sealed record NodePath(NodeSpec Main,NodeSpec? Previous,NodeSpec? Next)
{
    internal List<NodeSpec> Sequence()
    {
        List<NodeSpec> sequence=[Main];
        if(Previous!=null)sequence.Add(Previous);
        if(Next!=null)sequence.Insert(0,Next);
        return sequence;
    }
    internal JsonArray Outbounds()
    {
        var sequence=Sequence();
        JsonArray chain=[];
        for(int i=0;i<sequence.Count;i++)
        {
            var ob=sequence[i].Checked().Outbound(i==0?"proxy":"hop"+i);
            if(i+1<sequence.Count)ob["streamSettings"]!["sockopt"]=new JsonObject{["dialerProxy"]="hop"+(i+1)};
            chain.Add(ob);
        }
        return chain;
    }
}
internal sealed record ProbeTarget(string Id,int Version,NodePath? Path);
internal sealed record Change(int Added,int Replaced,int Removed,int Skipped,int Duplicates,int Preserved)
{
    internal string Message=>$"新增 {Added} · 更新 {Replaced} · 移除 {Removed}"+
        (Skipped>0?$" · 跳过 {Skipped} 条不支持的记录":"")+(Duplicates>0?$" · 重复 {Duplicates}":"")+
        (Preserved>0?$" · 保留 {Preserved} 个在用或收藏节点":"");
}
internal sealed class Catalog
{
    internal const int MaxNodes=10000;
    internal LibraryData Book {get;private set;}=new([],[]);
    internal string Warning {get;private set;}="";
    internal int Revision{get;private set;}
    private static string Vault=>Data.FileName("library.v2");
    private bool locked;
    private sealed record Review(NodeGroup Group, List<LibraryNode> Nodes, Downloaded Download);
    private readonly Dictionary<string,Review> reviews=[];
    private Dictionary<string,ProbeTarget> targets=[];
    internal IEnumerable<ProbeTarget> Targets=>targets.Values;
    private Dictionary<string,ProbeTarget> IndexPaths(LibraryData book,int version)
    {
        var groups=book.Groups.ToDictionary(g=>g.Id);
        var specs=book.Items.ToDictionary(n=>n.Id,n=>n.Spec);
        return book.Items.ToDictionary(n=>n.Id,n=>{
            var g=groups.GetValueOrDefault(n.Group);
            var path=new NodePath(n.Spec,specs.GetValueOrDefault(g?.Previous??""),specs.GetValueOrDefault(g?.Next??""));
            if(targets.TryGetValue(n.Id,out var current)&&current.Path==path)return current;
            return new ProbeTarget(n.Id,version,path);
        });
    }
    internal Catalog()
    {
        if(!File.Exists(Vault))return;
        try
        {
            if(new FileInfo(Vault).Length>40_000_000)throw new InvalidDataException();
            var bytes=ProtectedData.Unprotect(File.ReadAllBytes(Vault),null,DataProtectionScope.CurrentUser);
            try{ Book=JsonSerializer.Deserialize<LibraryData>(bytes,Data.Json)??throw new InvalidDataException(); }
            finally{CryptographicOperations.ZeroMemory(bytes);}
            if(Book.Version!=2||Book.Items==null||Book.Groups==null) throw new InvalidDataException();
            VerifyLinks(Book);
            targets=IndexPaths(Book,0);
        }
        catch
        {
            locked=true; Book=new([],[]);
            Warning="节点库无法解密，已停止写入。请使用保存时的 Windows 账户。";
        }
    }
    private void Commit(LibraryData next)
    {
        if(locked)throw new InvalidOperationException(Warning);
        if(next.Items.Count>MaxNodes||next.Groups.Count>120)throw new InvalidDataException("节点库最多保存 10000 个节点和 120 个分组。");
        if(next.Items.Select(n=>n.Id).Distinct().Count()!=next.Items.Count ||next.Groups.Select(g=>g.Id).Distinct().Count()!=next.Groups.Count)
            throw new InvalidDataException("记录编号冲突。");
        VerifyLinks(next);
        var indexed=IndexPaths(next,Revision+1);
        var raw=JsonSerializer.SerializeToUtf8Bytes(next,Data.Json);
        byte[] cipher;
        try
        {
            if(raw.Length>35_000_000)throw new InvalidDataException("节点库过大，请先精简节点。");
            cipher=ProtectedData.Protect(raw,null,DataProtectionScope.CurrentUser);
        }
        finally{CryptographicOperations.ZeroMemory(raw);}
        Directory.CreateDirectory(Data.Folder);
        string tmp=Vault+"."+Data.Id()+".tmp";
        try
        {
            using(var file=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            {file.Write(cipher);file.Flush(true);}
            File.Move(tmp,Vault,true);
        }
        finally { if(File.Exists(tmp))File.Delete(tmp); }
        Book=next;targets=indexed;Revision++;
        foreach(var review in reviews.Values.ToArray())
            if(!Book.Groups.Contains(review.Group)||!review.Nodes.SequenceEqual(Book.Items.Where(n=>n.Group==review.Group.Id)))
                reviews.Remove(review.Group.Id);
    }
    private static void VerifyLinks(LibraryData data)
    {
        var ids=data.Items.ToDictionary(n=>n.Id);
        var groups=data.Groups.ToDictionary(g=>g.Id);
        foreach(var node in data.Items)if(node.Group!=""&&!groups.ContainsKey(node.Group))throw new InvalidDataException("节点分组不存在。");
        // A group's pre/post nodes are single endpoints. Prevent ambiguous or recursive chains.
        foreach(var g in data.Groups)
        {
            if(g.Previous!=""&&g.Previous==g.Next)throw new InvalidDataException("前置和落地不能选择同一个节点。");
            foreach(var id in new[]{g.Previous,g.Next}.Where(id=>id!=""))
            {
                if(!ids.TryGetValue(id,out var other)||other.Group==g.Id)throw new InvalidDataException("前置或落地节点不存在或在同一组。");
                if(groups.TryGetValue(other.Group,out var parent)&&(parent.Previous!=""||parent.Next!=""))
                    throw new InvalidDataException("不能嵌套已经带代理链的分组。");
            }
        }
    }
    internal LibraryNode Get(string id)=>Book.Items.FirstOrDefault(n=>n.Id==id)??throw new InvalidDataException("节点不存在。");
    internal NodeGroup Group(string id)=>Book.Groups.FirstOrDefault(g=>g.Id==id)??throw new InvalidDataException("分组不存在。");
    internal string[] Locate(byte[] active)
    {
        var saved=JsonNode.Parse(active)!.AsArray();
        static bool Match(NodeSpec endpoint,JsonNode original)
        {
            var settings=original["settings"];
            if(settings==null||original["protocol"]?.ToString()!=endpoint.Protocol)return false;
            var network=original["streamSettings"]?["network"]?.ToString();
            var security=original["streamSettings"]?["security"]?.ToString();
            if(network is null or "" or "tcp")network="raw";
            if(security is null or "")security="none";
            if(network!=endpoint.Network||security!=endpoint.Security)return false;
            var expected=endpoint.Outbound("check")["settings"];
            foreach(var key in new[]{"address","port","id","user","pass","password"})
                if((settings[key]?.ToString()??"")!=(expected?[key]?.ToString()??""))return false;
            return true;
        }
        var result=new List<string>();
        foreach(var item in Book.Items)
        {
            var chain=targets[item.Id].Path!.Sequence();
            if(chain.Count!=saved.Count)continue;
            if(chain.Select((spec,index)=>Match(spec,saved[index]!)).All(ok=>ok))result.Add(item.Id);
        }
        return result.ToArray();
    }
    internal byte[] Resolve(string id)
    {
        if(!targets.TryGetValue(id,out var target))throw new InvalidDataException("节点不存在。");
        return JsonSerializer.SerializeToUtf8Bytes(target.Path!.Outbounds());
    }
    private static string Label(string s,int maxLength=100)
    {
        if(string.IsNullOrWhiteSpace(s)||s.Length>maxLength||s.Any(char.IsControl)||s.Contains("://"))
            throw new InvalidDataException("请输入有效名称，不要在名称内填写链接。");
        return s.Trim();
    }
    internal NodeGroup SaveGroup(string id,string title,string url,string agent,bool enabled,int hours,string route,
        string previous,string next,bool clear)
    {
        var old=id==""?new NodeGroup(Data.Id(),""):Group(id);
        var name=Label(title);
        if(Book.Groups.Any(g=>g.Id!=old.Id&&g.Name.Equals(name,StringComparison.OrdinalIgnoreCase)))throw new InvalidDataException("分组名称已存在。");
        url=url.Trim();
        if(url==""&&!clear)url=old.Url;
        if(url!=""&&!SubscriptionClient.ValidUrl(url))throw new InvalidDataException("请填写完整 HTTPS 订阅地址，不能包含用户凭据或片段。");
        if(url!=""&&Book.Groups.Any(g=>g.Id!=old.Id&&g.Url==url))throw new InvalidDataException("此订阅已存在，请编辑原分组。");
        if(route is not ("route" or "system" or "provider")||hours is not (0 or 1 or 3 or 6 or 12 or 24 or 48 or 168))
            throw new InvalidDataException("更新方式或间隔无效。");
        if(old.Url==""&&url!=""&&Book.Items.Any(n=>n.Group==old.Id))throw new InvalidDataException("请新建订阅分组，避免覆盖手动节点。");
        bool same=old.Url==url;
        var updated=old with {Name=name,Url=url,Agent=SubscriptionClient.CheckAgent(agent),Enabled=enabled,
            Hours=url==""?0:hours,Route=route,Previous=previous,Next=next,
            Usage=same?old.Usage:null,Updated=same?old.Updated:null,Attempt=same?old.Attempt:null,Error=""};
        var groups=Book.Groups.ToList();if(id=="")groups.Add(updated);else groups[groups.IndexOf(old)]=updated;
        Commit(Book with{Groups=groups});return updated;
    }
    private bool Referenced(string id)=>Book.Groups.Any(g=>g.Previous==id||g.Next==id);
    internal void RemoveGroup(string id,bool removeNodes,string selected)
    {
        var group=Group(id);
        var affected=Book.Items.Where(n=>n.Group==id).ToList();
        if((group.Previous!=""||group.Next!="")&&affected.Any(n=>n.Id==selected))
            throw new InvalidOperationException("已选节点正在使用本组的代理链，请先选用其他节点。");
        if(removeNodes&&affected.Any(n=>n.Id==selected||Referenced(n.Id)))throw new InvalidOperationException("此组包含已选或被引用的节点，请先换线或选择保留节点。");
        Commit(new(Book.Groups.Where(g=>g.Id!=id).ToList(),
            Book.Items.Where(n=>!removeNodes||n.Group!=id).Select(n=>n.Group==id?n with {Group="",SourceKey=""}:n).ToList()));
    }
    internal void Remove(IEnumerable<string> ids,string selected)
    {
        var deleting=ids.ToHashSet();
        if(deleting.Count==0||deleting.Contains(selected)||deleting.Any(Referenced))throw new InvalidOperationException("请先切换已选节点或移除对该节点的引用。");
        Commit(Book with {Items=Book.Items.Where(n=>!deleting.Contains(n.Id)).ToList()});
    }
    internal void Favorite(string id)
    {
        var current=Get(id);
        Commit(Book with{Items=Book.Items.Select(n=>n.Id==id?n with {Favorite=!current.Favorite}:n).ToList()});
    }
    internal void Edit(string id,string name,string group,NodeSpec? replacement)
    {
        var item=Get(id); string alias=Label(name,110);
        bool fromFeed=item.Group!=""&&Group(item.Group).Url!="";
        if(group!=""&&item.Group!=group&&Group(group).Url!="")throw new InvalidDataException("手动节点不能移入订阅分组。");
        if(fromFeed&&(replacement!=null||group!=item.Group))throw new InvalidDataException("订阅中的节点只支持修改本地别名。");
        var edited=item with{Alias=alias,Spec=replacement?.Checked()??item.Spec,Group=group,SourceKey=item.Group==group?item.SourceKey:""};
        Commit(Book with {Items=Book.Items.Select(n=>n.Id==id?edited:n).ToList()});
    }
    internal Change Add(IEnumerable<Incoming> content,string group,int skipped=0,int duplicates=0)
    {
        if(group!=""&&Group(group).Url!="")throw new InvalidDataException("请选择手动分组。");
        var list=Book.Items.ToList();var seen=list.Where(n=>n.Group==group).Select(n=>n.Spec).ToHashSet();
        int added=0;
        foreach(var incoming in content)
        {
            var spec=incoming.Spec.Checked();
            if(!seen.Add(spec)){duplicates++;continue;}
            list.Add(new(Data.Id(),NodeSpec.CleanName(incoming.Name,spec.Host),spec,group));added++;
        }
        if(added>0)Commit(Book with{Items=list});
        return new(added,0,0,skipped,duplicates,0);
    }
    internal Change ImportV2(V2Snapshot source)
    {
        if(source.Groups.Count==0||source.Groups.Sum(g=>g.Nodes.Count)==0)throw new InvalidDataException("没有找到可导入的节点。");
        var groups=Book.Groups.ToList();
        var items=Book.Items.ToList();
        var mappings=new Dictionary<V2Group,string>();
        int added=0,changed=0,duplicate=0;
        foreach(var incoming in source.Groups)
        {
            var key="v2:"+incoming.Key;
            var known=groups.Find(g=>g.ImportId==key)??groups.Find(g=>g.Url!=""&&g.Url==incoming.Url);
            var title=incoming.Name;
            for(int k=2;groups.Any(g=>g.Name==title&&g.Id!=known?.Id);k++) title=incoming.Name+" ("+k+")";
            if(known==null)
            {
                string agent;
                try{agent=SubscriptionClient.CheckAgent(incoming.Agent);}catch{agent=SubscriptionClient.DefaultAgent;}
                known=new(Data.Id(),title,incoming.Url,agent,incoming.Enabled,ImportId:key);
                groups.Add(known);
            }
            mappings.Add(incoming,known.Id);
            foreach(var node in incoming.Nodes)
            {
                var record=items.Find(n=>n.Group==known.Id && n.SourceKey!="" && n.SourceKey==node.SourceKey);
                record??=items.Find(n=>n.Group==known.Id && n.Spec==node.Spec&&n.Name==node.Name);
                if(record!=null)
                {
                    var edit=record with {Name=node.Name,Spec=node.Spec,SourceKey=node.SourceKey};
                    items[items.IndexOf(record)]=edit;
                    if(record==edit)duplicate++;else changed++;
                }
                else{items.Add(new(Data.Id(),node.Name,node.Spec,known.Id,node.SourceKey));added++;}
            }
        }
        foreach(var pair in mappings)
        {
            var g=groups.Single(g=>g.Id==pair.Value);
            string Lookup(string title)
            {
                if(string.IsNullOrWhiteSpace(title))return "";
                var matches=items.Where(n=>n.SourceKey!=""&&(n.Name==title||n.SourceKey==title)&&n.Group!=g.Id).ToList();
                if(matches.Count!=1)throw new InvalidDataException("前置或落地节点有重名或缺失。请先在 v2rayN 中处理，未写入任何更改。");
                return matches[0].Id;
            }
            groups[groups.IndexOf(g)]=g with{Previous=Lookup(pair.Key.Previous),Next=Lookup(pair.Key.Next)};
        }
        Commit(new(groups,items));
        return new(added,changed,0,source.Skipped,duplicate,0);
    }
    private static bool NeedsReview(int before,ParsedNodes after)
        =>after.Items.Count*2<before||(after.Rejected>0&&after.Items.Count<before);
    internal bool StageIfNeeded(string id,Downloaded feed)
    {
        var group=Group(id);
        var before=Book.Items.Where(n=>n.Group==id).ToList();
        if(feed.Parsed.Items.Count==0||!NeedsReview(before.Count,feed.Parsed))return false;
        reviews[id]=new(group,before,feed);Revision++;return true;
    }
    internal void DiscardReview(string id)
    {
        if(reviews.Remove(id))Revision++;
    }
    internal Change AcceptReview(string id,string selected)
    {
        if(!reviews.TryGetValue(id,out var review))throw new InvalidOperationException("分组已更改，请重新更新后再确认。");
        var result=Replace(id,review.Download,selected,true);
        DiscardReview(id);return result;
    }
    private object? Pending(string id)
    {
        if(!reviews.TryGetValue(id,out var review))return null;
        var parsed=review.Download.Parsed;
        return new {count=parsed.Items.Count,skipped=parsed.Rejected};
    }
    internal Change Replace(string id,Downloaded feed,string selected,bool approved)
    {
        var group=Group(id);
        if(group.Url==""||!group.Enabled)throw new InvalidOperationException("订阅未启用。");
        var previous=Book.Items.Where(n=>n.Group==id).ToList();
        if(feed.Parsed.Items.Count==0)throw new InvalidDataException("订阅内容为空。");
        if(!approved&&NeedsReview(previous.Count,feed.Parsed))throw new InvalidDataException("订阅数量异常减少或存在无法识别的记录，原节点已保留。请手动更新并核对。");
        var list=Book.Items.Where(n=>n.Group!=id).ToList();
        int added=0,changed=0,kept=0;
        var seen=new HashSet<string>();
        var exact=previous.ToLookup(n=>n.Spec);
        var identity=previous.ToLookup(n=>(n.Name,n.Spec.Protocol,n.Spec.Host,n.Spec.Port));
        foreach(var item in feed.Parsed.Items)
        {
            var same=exact[item.Spec].FirstOrDefault(n=>!seen.Contains(n.Id));
            var possible=identity[(item.Name,item.Spec.Protocol,item.Spec.Host,item.Spec.Port)];
            if(same==null&&possible.Count()==1&&!seen.Contains(possible.First().Id))same=possible.First();
            if(same==null){list.Add(new(Data.Id(),item.Name,item.Spec,id));added++;}
            else
            {
                seen.Add(same.Id);
                var updated=same with {Name=item.Name,Spec=item.Spec};
                list.Add(updated);if(same!=updated)changed++;
            }
        }
        var groups=Book.Groups.ToList();
        string rescue="";
        foreach(var removed in previous.Where(n=>!seen.Contains(n.Id)))
        {
            if(removed.Id==selected || removed.Favorite || Referenced(removed.Id))
            {
                // Detaching from a chained group would silently change how this node connects.
                if(rescue==""&&(group.Previous!=""||group.Next!=""))
                {
                    string stem="已保留 · "+group.Name[..Math.Min(80,group.Name.Length)];
                    var match=groups.Find(g=>g.Url==""&&g.Name==stem&&g.Previous==group.Previous&&g.Next==group.Next);
                    if(match==null)
                    {
                        string name=stem;
                        for(int k=2;groups.Any(g=>g.Name==name);k++)name=stem+" ("+k+")";
                        match=new NodeGroup(Data.Id(),name,Previous:group.Previous,Next:group.Next);
                        groups.Add(match);
                    }
                    rescue=match.Id;
                }
                list.Add(removed with {Group=rescue,SourceKey=""});
                kept++;
            }
        }
        var now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var next=group with {Updated=now,Attempt=now,Usage=feed.Usage,Error="",Skipped=feed.Parsed.Rejected};
        Commit(new(groups.Select(g=>g.Id==id?next:g).ToList(),list));
        return new(added,changed,previous.Count-seen.Count-kept,feed.Parsed.Rejected,feed.Parsed.Duplicate,kept);
    }
    internal void MarkFailure(string id,string message)
    {
        var now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Commit(Book with{Groups=Book.Groups.Select(g=>g.Id==id?g with {Error=message,Attempt=now}:g).ToList()});
    }
    internal object View(bool dbAvailable)
    {
        var names=Book.Items.ToDictionary(n=>n.Id,n=>n.Title);
        return new
        {
            revision=Revision,warning=Warning,dbAvailable,
            groups=Book.Groups.Select(g=>new{
                g.Id,g.Name,subscription=g.Url!="",g.Enabled,g.Hours,g.Route,g.Previous,g.Next,g.Updated,g.Attempt,g.Error,g.Usage,g.Skipped,
                host=g.Url!=""&&Uri.TryCreate(g.Url,UriKind.Absolute,out var uri)?uri.IdnHost:"",
                agent=g.Agent is "" or SubscriptionClient.DefaultAgent?"":g.Agent,
                previousName=names.GetValueOrDefault(g.Previous),nextName=names.GetValueOrDefault(g.Next),
                count=Book.Items.Count(n=>n.Group==g.Id),review=Pending(g.Id)
            }).ToArray(),
            items=Book.Items.Select(n=>new {
                n.Id,name=n.Title,n.Group,n.Favorite,version=targets[n.Id].Version,proto=n.Spec.Protocol,host=n.Spec.Host,port=n.Spec.Port,
                unavailable=TunnelPlan.Unsupported(targets[n.Id].Path!),
                sni=n.Spec.Sni,cipher=n.Spec.Cipher,hasAuth=n.Spec.User!=""||n.Spec.Secret!="",
                transport=n.Spec.Network,security=n.Spec.Security,referenced=Referenced(n.Id),
                linked=Book.Groups.Any(g=>g.Id==n.Group&&(g.Previous!=""||g.Next!=""))
            }).ToArray()
        };
    }
}
