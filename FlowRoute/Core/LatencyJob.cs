namespace FlowRoute;

internal sealed record Reading(string Id,int Version,int? Ms,string State);
internal sealed record LatencyUpdate(int Run,bool All,int Total,int Done,int Ok,bool Running,bool Stopping,
    bool Canceled,bool Error,string[] Testing,Reading[] Results);

// The UI polls only new observations. Credentials and generated configs never
// cross the bridge, and the job does not need a WebView or Dispatcher to finish.
internal sealed class LatencyJob:IDisposable
{
    internal delegate Task Runner(ProbeTarget[] targets,Action<string> begin,Action<Reading> end,CancellationToken cancel);
    private readonly object sync=new();
    private readonly List<Reading> readings=[];
    private readonly HashSet<string> testing=[];
    private readonly CancellationTokenSource stop=new();
    private readonly int run,total;
    private readonly bool all;
    private bool running=true,failed;
    private int ok;
    internal Task Completion{get;}
    internal bool Running{get{lock(sync)return running;}}

    internal LatencyJob(int number,bool bulk,ProbeTarget[] targets,Runner runTests)
    {
        run=number;all=bulk;total=targets.Length;
        Completion=Task.Run(async ()=>{
            try
            {
                await runTests(targets,Begin,Finish,stop.Token);
            }
            catch(OperationCanceledException) when(stop.IsCancellationRequested){}
            catch{lock(sync)failed=true;}
            finally
            {
                lock(sync)
                {
                    if(!stop.IsCancellationRequested&&readings.Count!=total)failed=true;
                    testing.Clear();running=false;
                }
            }
        });
    }
    private void Begin(string id){lock(sync)testing.Add(id);}
    private void Finish(Reading result)
    {
        lock(sync)
        {
            testing.Remove(result.Id);
            if(stop.IsCancellationRequested)return;
            readings.Add(result);
            if(result.Ms.HasValue)ok++;
        }
    }
    internal LatencyUpdate Read(int after)
    {
        lock(sync)
        {
            bool stopping=stop.IsCancellationRequested&&readings.Count<total;
            return new(run,all,total,readings.Count,ok,running,stopping&&running,stopping&&!running,failed,
                testing.ToArray(),readings.Skip(Math.Max(0,after)).ToArray());
        }
    }
    internal void Cancel(){if(Running)stop.Cancel();}
    public void Dispose()
    {
        Cancel();
        if(Completion.Wait(TimeSpan.FromSeconds(2)))stop.Dispose();
        else _=Completion.ContinueWith(_=>stop.Dispose(),TaskScheduler.Default);
    }
}

internal sealed partial class Controller
{
    private LatencyJob? latency;
    private int latencySerial;
    internal bool Testing=>latency?.Running==true;
    internal LatencyUpdate StartLatency(string id,LatencyJob.Runner? runner=null)
    {
        if(shuttingDown||Device||Opening)throw new InvalidOperationException("请先关闭代理再测延迟。");
        if(Testing)throw new InvalidOperationException("正在测延迟，请等待完成或先取消。");
        if(cancelFeeds!=null)throw new InvalidOperationException("订阅正在更新，完成后再测延迟。");
        var targets=library.Targets.Concat(Preferences.Nodes.Select(n=>new ProbeTarget(n.Id,0,null)))
            .Where(t=>id==""||t.Id==id).ToArray();
        if(targets.Length==0)throw new InvalidOperationException("没有可测试的节点。");
        latency?.Dispose();
        latency=new(++latencySerial,id=="",targets,runner??new LatencyProbe().Run);
        return latency.Read(0);
    }
    internal LatencyUpdate ReadLatency(int run,int after,bool cancel=false)
    {
        if(latency==null||run!=latencySerial)throw new InvalidOperationException("本轮测试已结束。");
        if(cancel)latency.Cancel();
        return latency.Read(after);
    }
}
