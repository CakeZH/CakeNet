#if DEBUG
using System.Windows;
using System.Net;
using System.Net.Sockets;
using System.Text;
namespace FlowRoute;

internal sealed partial class IntranetWindow
{
    // Debug-only. The browser must actually use the supplied loopback
    // endpoint. No browser hooks provide synthetic successful responses.
    internal static async Task<bool> TestOffline(Window owner)
    {
        var site=IntranetSite.Parse("http://portal.test");
        using var listener=new TcpListener(IPAddress.Loopback,0);
        listener.Start();
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(18));
        var ct=timeout.Token;
        int original=((IPEndPoint)listener.LocalEndpoint).Port,local=original,channel=0;
        int posts=0,accounts=0,foreign=0,arrivals=0;
        if(Environment.GetEnvironmentVariable("CAKENET_TEST_SITE_WINDOW")=="1"&&
            Environment.GetEnvironmentVariable("CAKENET_TEST_GATE") is string code)
        {
            var parts=code.Split('/');
            if(parts.Length!=2||!int.TryParse(parts[0],out local)||!int.TryParse(parts[1],out channel)||
                local is <1024 or >65535||channel is <1024 or >65535||ProcessMap.Owner(local)<=0||ProcessMap.Owner(local)!=ProcessMap.Owner(channel))
                throw new InvalidOperationException("Expected loopback test harness");
        }
        async Task Bind(int pid,long birth)
        {
            if(channel==0)return;
            using var control=new TcpClient();
            await control.ConnectAsync(IPAddress.Loopback,channel,ct);
            var data=control.GetStream();
            await data.WriteAsync(Encoding.ASCII.GetBytes(FormattableString.Invariant($"{pid} {birth} {original}\n")),ct);
            var ack=new byte[1];
            await data.ReadExactlyAsync(ack,ct);
            if(ack[0]!=1)throw new InvalidOperationException("Browser bind failed");
        }
        var trace=new System.Collections.Concurrent.ConcurrentQueue<string>();
        async Task Reply(TcpClient client)
        {
            using(client)
            try
            {
                var stream=client.GetStream();
                using var input=new StreamReader(stream,Encoding.ASCII,false,4096,true);
                Interlocked.Increment(ref arrivals);
                string first=await input.ReadLineAsync(ct)??"";
                if(first.Length==0)return;
                if(channel!=0)first=first.Replace(" /"," http://portal.test/");
                trace.Enqueue(first.Contains("portal.test")?first:"other");
                int length=0;
                bool auth=false;
                while(await input.ReadLineAsync(ct) is {Length:>0} line)
                {
                    if(line.StartsWith("Content-Length: ",StringComparison.OrdinalIgnoreCase))length=int.Parse(line[16..]);
                    if(line.Equals("Cookie: fixture=1",StringComparison.OrdinalIgnoreCase))auth=true;
                }
                if(length is <0 or >256)return;
                var chars=new char[length];
                if(length!=0&&await input.ReadBlockAsync(chars.AsMemory(),ct)!=length)return;
                string status="200 OK",extra="",content;
                if(first=="GET http://portal.test/ HTTP/1.1")
                {
                    content="<form id='sign' method='post' action='/login'><input name='x' value='1'></form><script>document.querySelector('#sign').submit()</script>";
                }
                else if(first=="POST http://portal.test/login HTTP/1.1"&&new string(chars)=="x=1"&&!auth)
                {
                    Interlocked.Increment(ref posts);
                    status="303 See Other";
                    extra="Location: /account\r\nSet-Cookie: fixture=1; Path=/; HttpOnly; SameSite=Strict\r\n";
                    content="Next";
                }
                else if(first=="GET http://portal.test/account HTTP/1.1"&&auth)
                {
                    Interlocked.Increment(ref accounts);
                    content="<title>Waiting</title><script src='http://offsite.test/other.js' onerror=\"document.title='Restricted'\" onload=\"document.title='FAIL'\"></script>";
                }
                else
                {
                    if(first.Contains("offsite.test",StringComparison.OrdinalIgnoreCase))Interlocked.Increment(ref foreign);
                    status="403 Forbidden";content="Denied";
                }
                byte[] bytes=Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\n{extra}Content-Type: text/html\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {content.Length}\r\n\r\n{content}");
                await stream.WriteAsync(bytes,ct);
            }
            catch(Exception e)when(e is IOException or OperationCanceledException or ObjectDisposedException){}
        }
        var serve=Task.Run(async()=>{
            var tasks=new List<Task>();
            try{while(!ct.IsCancellationRequested)tasks.Add(Reply(await listener.AcceptTcpClientAsync(ct)));}
            catch(Exception e)when(e is OperationCanceledException or ObjectDisposedException or SocketException){}
            await Task.WhenAll(tasks);
        });
        var w=new IntranetWindow(owner,site,local,()=>true)
            {ShowActivated=false,ShowInTaskbar=false,WindowStartupLocation=WindowStartupLocation.Manual,Left=-9200,Top=-9200};
        try
        {
            await w.Open(Bind);
            var c=w.browser.CoreWebView2;
            c.NavigationCompleted+=(_,a)=>trace.Enqueue(a.WebErrorStatus.ToString()+" "+a.HttpStatusCode);
            while(!ct.IsCancellationRequested&&c.DocumentTitle is not ("Restricted" or "FAIL"))await Task.Delay(50);
            if(c.DocumentTitle!="Restricted"||c.Source!=site.Origin+"/account"||posts!=1||accounts!=1||foreign!=0||
                !c.Profile.IsInPrivateModeEnabled||c.Settings.IsWebMessageEnabled||c.Settings.AreHostObjectsAllowed||
                c.Settings.IsPasswordAutosaveEnabled||c.Settings.IsGeneralAutofillEnabled||
                await c.ExecuteScriptAsync("document.cookie")!="\"\"")
                throw new InvalidOperationException($"Window fixture failed {arrivals}/{posts}/{accounts}/{foreign} {w.line.Text} {string.Join(" | ",trace.Take(10))}");
            var dir=w.profile;
            w.Close();
            await w.cleanup.WaitAsync(TimeSpan.FromSeconds(12));
            if(dir==null||Directory.Exists(dir))throw new InvalidOperationException("WebView profile cleanup failed");
            return true;
        }
        finally
        {
            if(w.IsVisible)w.Close();
            timeout.Cancel();listener.Stop();
            await serve.WaitAsync(TimeSpan.FromSeconds(2));
        }
    }
}
#endif
