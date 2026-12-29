using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using FlowRoute;
internal static partial class Checks
{
    sealed class FixtureHttp(Func<HttpRequestMessage,HttpResponseMessage> handler):HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            return Task.FromResult(handler(request));
        }
    }
    private static async Task LibraryChecks()
    {
        var origin=Data.Folder;
        Data.Folder=Path.Combine(origin,"library-tests");
        try
        {
            const string address="https://service.invalid/unique-link-secret?token=sensitive-deadbeef";
            var lib=new Catalog();
            NodeGroup Sub()=>lib.SaveGroup("","Customer",address,"",true,0,"system","","",false);
            var g=Sub();
            Invalid(()=>Sub(),"no duplicate group");
            Assert(!SubscriptionClient.ValidUrl("http://example.test/feed")&&!SubscriptionClient.ValidUrl("https://127.0.0.1/share")&&
                !SubscriptionClient.ValidUrl("https://user:pass@example.test/feed"),"reject insecure subscription URLs");
            Invalid(()=>SubscriptionClient.CheckAgent("normal\r\nAuthorization: abc"),"reject injected headers");
            var first=new NodeSpec("vless","egress.example",443,"10000000-0000-4000-8000-100000000001",Security:"tls",Sni:"egress.example",Encryption:"none").Checked();
            var second=new NodeSpec("vmess","vm.example",8443,"10000000-0000-4000-8000-100000000002",Cipher:"auto").Checked();
            var ss=new NodeSpec("shadowsocks","ss.example",4123,"ss-token+/:=-x",Cipher:"aes-256-gcm").Checked();
            var socks=new NodeSpec("socks","127.0.0.1",9,"local-fixture-secret","test").Checked();
            var noChange=new ConnectionEdit(socks.Host,socks.Port,"","",false,"","");
            Assert(socks.WithConnection(noChange)==socks,"blank edit keeps credentials on same endpoint");
            Invalid(()=>socks.WithConnection(noChange with {Host="new.example"}),"never forward saved credentials to edited endpoint");
            Assert(socks.WithConnection(noChange with {RemoveAuth=true}) is {Secret:"",User:""},"explicit credential removal");
            var trojan=new NodeSpec("trojan","edge.example",443,"123@foo/?-:bar",Security:"tls",Network:"ws",Path:"/ws",HeaderHost:"host.example").Checked();
            var xhttp=first with {Network="xhttp",Path="/stream",Mode="auto",HeaderHost="stream.example",Alpn="h2,http/1.1"};
            foreach(var item in new[]{first,second,ss,socks,trojan,xhttp})
            {
                var parsed=NodeCodec.Single(item.Link("示例 中文 #A"));
                Assert(parsed.Name=="示例 中文 #A"&&parsed.Spec==item,"round trip "+item.Protocol+" "+item.Network);
                await Engine.Check(JsonSerializer.SerializeToUtf8Bytes(new[]{item.Outbound("proxy")}),FreePort());
                Assert(true,"Xray accepts "+item.Protocol+" "+item.Network);
            }
            string lines=first.Link("Alpha")+"\r\n"+second.Link("Bravo")+"\n"+first.Link("Duplicate")+"\nmalformed";
            var encoded=Convert.ToBase64String(Encoding.UTF8.GetBytes(lines)).Replace('/','_').Replace('+','-').TrimEnd('=');
            var list=NodeCodec.Parse(encoded);
            Assert(list.Items.Count==2&&list.Rejected==1&&list.Duplicate==1,"Base64 feed with bad and repeated records");
            await NodeCodec.Validate(list.Items);
            Assert(true,"offline validation of mixed feed");
            bool refused=false;
            try{await NodeCodec.Validate([new("bad",ss with {Cipher="unknown-aead"})]);}
            catch(InvalidDataException){refused=true;}
            Assert(refused,"unsupported cipher blocked before commit");
            Invalid(()=>NodeCodec.Parse(""),"reject empty feed");
            Invalid(()=>NodeCodec.Parse("http://provider.invalid/error"),"unsupported page cannot create a node");
            int calls=0;
            using var http=new HttpClient(new FixtureHttp(req=>{
                calls++;
                Assert(req.RequestUri!.Host=="service.invalid"&&req.Headers.UserAgent.ToString()==SubscriptionClient.DefaultAgent,"request configured User-Agent");
                if(calls==1)return new HttpResponseMessage(HttpStatusCode.Found){Headers={Location=new Uri("/second",UriKind.Relative)}};
                var response=new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(encoded)};
                response.Headers.TryAddWithoutValidation("Subscription-Userinfo","upload=230; download=345; total=1024; expire=1950000000");
                return response;
            }));
            var feed=await SubscriptionClient.Fetch(http,g,CancellationToken.None);
            Assert(calls==2 && feed.Usage is {Used:575,Total:1024,Expires:1950000000},"same host redirect and usage metadata");
            var change=lib.Replace(g.Id,feed,"current",true);
            Assert(change.Added==2&&lib.Book.Items.Count==2,"subscription populated");
            var raw=Encoding.UTF8.GetString(File.ReadAllBytes(Data.FileName("library.v2")));
            var publicState=JsonSerializer.Serialize(lib.View(true),Data.Json);
            Assert(!raw.Contains("sensitive-deadbeef")&&!raw.Contains(first.Secret)&&!publicState.Contains(first.Secret)&&!publicState.Contains("sensitive-deadbeef"),"protect node and subscription credentials at rest and in UI state");
            foreach(var category in new[]{"redirect","fail","empty","html","unsupported","oversize"})
            {
                using var mock=new HttpClient(new FixtureHttp(_=>category switch{
                    "redirect"=>new HttpResponseMessage(HttpStatusCode.TemporaryRedirect){Headers={Location=new Uri("https://other.test/unsafe")}},
                    "fail"=>new HttpResponseMessage(HttpStatusCode.Unauthorized),
                    "empty"=>new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent("")},
                    "html"=>new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent("<html>expired</html>")},
                    "unsupported"=>new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent("other://bad")},
                    _=>new HttpResponseMessage(HttpStatusCode.OK){Content=new ByteArrayContent(new byte[5_000_001])}
                }));
                try{await SubscriptionClient.Fetch(mock,g,CancellationToken.None);throw new Exception("invalid response accepted");}
                catch(InvalidDataException ex){
                    Assert(!ex.Message.Contains("sensitive-deadbeef")&&lib.Book.Items.Count==2,"safe feed rejection "+category);
                }
            }
            lib=new Catalog();
            Assert(lib.Group(g.Id).Url==address&&lib.Book.Items.Count==2,"library encrypted reload");
            var main=lib.Book.Items.First(n=>n.Name=="Alpha");
            var star=lib.Book.Items.First(n=>n.Name=="Bravo");
            lib.Favorite(star.Id);lib.Edit(main.Id,"Local name",g.Id,null);
            var manual=lib.SaveGroup("","My group","","",true,0,"system",main.Id,"",false);
            lib.Add([new Incoming("child",socks)],manual.Id);
            var child=lib.Book.Items.First(n=>n.Group==manual.Id);
            Assert(JsonNode.Parse(lib.Resolve(child.Id))!.AsArray().Count==2,"chained group uses previous node");
            Assert(lib.Locate(lib.Resolve(child.Id)).SequenceEqual([child.Id]),"locate multi-hop node without changing selection");
            Assert(Profiles.Summary(lib.Resolve(child.Id))=="VLESS → SOCKS","chain displayed in connection order");
            Invalid(()=>lib.SaveGroup(manual.Id,"My group","","",true,0,"system",child.Id,"",false),"reject self-reference");
            string rotated=(first with {Secret="10000000-0000-4000-8000-100000000003"}).Link("Alpha");
            var update=lib.Replace(g.Id,new(NodeCodec.Parse(rotated+"\n"+trojan.Link("Charlie")),null),main.Id,true);
            Assert(update.Preserved==1&&lib.Get(star.Id).Group==""&&lib.Get(star.Id).Favorite,"keep dropped favorites");
            Assert(lib.Get(main.Id).Title=="Local name"&&lib.Get(main.Id).Spec.Secret.EndsWith('3'),"stable identity through token rotation");
            var newer=lib.Replace(g.Id,new(NodeCodec.Parse(ss.Link("Delta")),null),"current",true);
            Assert(newer.Preserved==1&&lib.Get(main.Id).Group==""&&lib.Resolve(child.Id).Length>0,"preserve referenced relay on subscription removal");
            bool denied=false;try{lib.Remove([main.Id],"current");}catch(InvalidOperationException){denied=true;}
            Assert(denied,"cannot remove a referenced node");
            lib.RemoveGroup(manual.Id,false,"current");
            Assert(lib.Get(child.Id).Group==""&&JsonNode.Parse(lib.Resolve(child.Id))!.AsArray().Count==1,"detach group and retain nodes");
            lib.Replace(g.Id,feed,"current",true);
            var active=lib.Book.Items.First(n=>n.Group==g.Id);
            lib.Replace(g.Id,new(NodeCodec.Parse(ss.Link("New")),null),active.Id,true);
            Assert(lib.Get(active.Id).Group=="","selected node survives removal");
            lib.SaveGroup(g.Id,"Customer","","",true,0,"system",main.Id,"",false);
            var original=new Downloaded(NodeCodec.Parse(first.Link("A")+"\n"+second.Link("B")+"\n"+trojan.Link("C")),null);
            lib.Replace(g.Id,original,"current",false);
            var linked=lib.Book.Items.First(n=>n.Group==g.Id);
            var small=new Downloaded(NodeCodec.Parse(ss.Link("D")),null);
            Invalid(()=>lib.Replace(g.Id,small,linked.Id,false),"guard against unexpected subscription shrinkage");
            Assert(lib.StageIfNeeded(g.Id,small)&&lib.Book.Items.Count(n=>n.Group==g.Id)==3,"manual confirmation leaves old records intact");
            lib.Favorite(linked.Id);
            denied=false;try{lib.AcceptReview(g.Id,linked.Id);}catch(InvalidOperationException){denied=true;}
            Assert(denied,"stale subscription confirmation invalidated after edit");
            denied=false;try{lib.RemoveGroup(g.Id,false,linked.Id);}catch(InvalidOperationException){denied=true;}
            Assert(denied,"cannot detach an active proxy chain");
            var before=lib.Resolve(linked.Id);
            Assert(lib.StageIfNeeded(g.Id,small)&&lib.AcceptReview(g.Id,linked.Id).Preserved==1&&
                lib.Get(linked.Id).Group!=g.Id&&before.SequenceEqual(new Catalog().Resolve(linked.Id)),"preserve selected node and chain through confirmed refresh");
            lib.Replace(g.Id,original,"current",true);
            var partial=new Downloaded(NodeCodec.Parse(ss.Link("D")+"\n"+first.Link("A")+"\ninvalid"),null);
            Assert(lib.StageIfNeeded(g.Id,partial),"partial response with skipped lines requires review");
            lib.DiscardReview(g.Id);
            Assert(new Catalog().Book.Items.Count(n=>n.Group==g.Id)==3,"cancel pending update leaves encrypted vault intact");
            var invalidFile=Data.FileName("library.v2");
            File.WriteAllText(invalidFile,"corrupt sample");
            var locked=new Catalog();
            bool blocked=false;try{locked.Add([new("safe",first)],"");}catch(InvalidOperationException){blocked=true;}
            Assert(blocked&&File.ReadAllText(invalidFile)=="corrupt sample","protect unreadable vault from overwrites");
        }
        finally {Data.Folder=origin;}
    }
}
