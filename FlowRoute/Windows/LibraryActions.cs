using System.Windows;
using System.Windows.Threading;
namespace FlowRoute;
internal sealed partial class Desktop
{
    private async Task<object?> LibraryAction(string action,JsonElement a)
    {
        string Text(string key)=>a.TryGetProperty(key,out var p)?p.GetString()??"":"";
        string id=Text("id");
        var lib=app.Library;
        if(capture!=null && action is "db-import" or "copy-share" or "sync" or "read-text")
            throw new InvalidOperationException("测试模式禁止外部操作。");
        if(action is "latency-read" or "latency-stop")
            return app.ReadLatency(a.GetProperty("run").GetInt32(),a.GetProperty("after").GetInt32(),action=="latency-stop");
        if(app.Testing&&action is "db-import" or "edit-node" or "delete-nodes" or "group-save" or "group-remove" or "accept-feed")
            throw new InvalidOperationException("请先完成或取消延迟测试，再修改节点配置。");
        if(app.Device && action is not ("check-node" or "cancel-sync" or "favorite" or "sync" or "keep-old" or "copy-share"))
            throw new InvalidOperationException("请先关闭代理再更改节点或测试延迟。");
        switch(action)
        {
            case "locate":
                var matches=lib.Locate(app.SelectedBytes("current"));
                if(matches.Length==0)throw new InvalidOperationException("没有找到与 v2rayN 最近配置匹配的节点，请确认已导入最新节点与代理链。");
                return matches;
            case "db-import":
                string? chosen=null;
                if(Text("pick")=="yes")
                {
                    chosen=Pick("选择 v2rayN 的 guiNDB.db","v2rayN 数据库|guiNDB.db");
                    if(chosen==null)return null;
                }
                return (await app.ImportV2(chosen)).Message;
            case "paste":
            case "read-text":
                string text;
                if(action=="read-text")
                {
                    var path=Pick("导入节点列表","分享链接或 Base64 列表|*.txt;*.conf;*.list");
                    if(path==null)return null;
                    if(new FileInfo(path).Length>5_000_000)throw new InvalidDataException("导入内容超过 5 MB。");
                    text=await File.ReadAllTextAsync(path);
                }
                else text=Text("value");
                var parsed=await Task.Run(()=>NodeCodec.Parse(text));
                await NodeCodec.Validate(parsed.Items);
                return lib.Add(parsed.Items,Text("group"),parsed.Rejected,parsed.Duplicate).Message;
            case "manual":
                NodeSpec spec;
                try { spec=a.GetProperty("spec").Deserialize<NodeSpec>(Data.Json)!.Checked(); }
                catch { throw new InvalidDataException("请检查节点的协议、地址、端口和认证信息。"); }
                await Engine.Check(JsonSerializer.SerializeToUtf8Bytes(new[]{spec.Outbound("proxy")}),app.Preferences.InternalPort);
                return lib.Add([new(NodeSpec.CleanName(Text("name"),spec.Host),spec)],Text("group")).Message;
            case "favorite":lib.Favorite(id);return true;
            case "edit-node":
                string link=Text("link");
                NodeSpec? edit=null;
                if(a.TryGetProperty("connection",out var fields)&&fields.ValueKind==JsonValueKind.Object)
                {
                    if(!string.IsNullOrWhiteSpace(link))throw new InvalidDataException("不能同时修改连接参数和替换链接。");
                    edit=lib.Get(id).Spec.WithConnection(fields.Deserialize<ConnectionEdit>(Data.Json)!);
                }
                if(!string.IsNullOrWhiteSpace(link))
                {
                    try { edit=NodeCodec.Single(link).Spec; }
                    catch { throw new InvalidDataException("替换链接无效。"); }
                }
                if(edit!=null)await Engine.Check(JsonSerializer.SerializeToUtf8Bytes(new[]{edit.Outbound("proxy")}),app.Preferences.InternalPort);
                lib.Edit(id,Text("name"),Text("group"),edit);return true;
            case "delete-nodes":
                lib.Remove(a.GetProperty("ids").EnumerateArray().Select(x=>x.GetString()??""),app.Preferences.Source);return true;
            case "copy-share":
                var record=lib.Get(id);
                if(record.Spec.Protocol=="http")throw new InvalidOperationException("此协议没有可导出的标准分享格式。");
                var share=record.Spec.Link(record.Title);
                Clipboard.SetText(share);
                // Only clear if the text still matches what the user explicitly copied.
                _=ExpireClipboard(share);return true;
            case "select-node":await app.SelectNode(id);return true;
            case "check-node":return await app.CheckNode(id);
            case "latency-start":
                if(capture!=null)
                {
#if DEBUG
                    return app.StartLatency(id,FixtureLatency);
#else
                    throw new InvalidOperationException();
#endif
                }
                return app.StartLatency(id);
            case "group-save":
                if(capture!=null&&a.GetProperty("hours").GetInt32()!=0)throw new InvalidDataException("测试模式不允许定时更新。");
                var group=lib.SaveGroup(id,Text("name"),Text("url"),Text("agent"),a.GetProperty("enabled").GetBoolean(),
                    a.GetProperty("hours").GetInt32(),Text("route"),Text("previous"),Text("next"),a.GetProperty("clear").GetBoolean());
                return group.Id;
            case "group-remove":
                lib.RemoveGroup(id,a.GetProperty("deleteNodes").GetBoolean(),app.Preferences.Source);return true;
            case "sync":app.BeginRefresh(id==""?null:id,true);return true;
            case "keep-old":lib.DiscardReview(id);return true;
            case "accept-feed":return lib.AcceptReview(id,app.Preferences.Source).Message;
            case "cancel-sync":app.CancelRefresh();return true;
            default:throw new InvalidOperationException("未识别的操作。");
        }
    }
#if DEBUG
    // Deterministic fake data for the isolated UI harness. Never contact an external host.
    private static async Task FixtureLatency(ProbeTarget[] targets,Action<string> begin,Action<Reading> finish,CancellationToken token)
    {
        await Parallel.ForEachAsync(Enumerable.Range(0,targets.Length),
            new ParallelOptions{MaxDegreeOfParallelism=LatencyProbe.Parallelism,CancellationToken=token},
            async (i,cancel)=>{
                var t=targets[i];begin(t.Id);
                await Task.Delay(155+i%3*20,cancel);
                string state=i%13==6?"timeout":i%19==3?"failed":"ok";
                finish(new(t.Id,t.Version,state=="ok"?26+(i*53+77)%311:null,state));
            });
    }
#endif
    private static async Task ExpireClipboard(string value)
    {
        await Task.Delay(60000);
        try { if(Clipboard.ContainsText()&&Clipboard.GetText()==value)Clipboard.Clear(); }catch{}
    }
}
