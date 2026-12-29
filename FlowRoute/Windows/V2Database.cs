using System.Text.Json.Nodes;
namespace FlowRoute;

internal sealed record V2Group(string Key,string Name,string Url,string Agent,bool Enabled,string Previous,string Next,List<Incoming> Nodes);
internal sealed record V2Snapshot(List<V2Group> Groups,int Skipped);

internal static class V2Database
{
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
    private static extern int sqlite3_open_v2([MarshalAs(UnmanagedType.LPUTF8Str)]string path,out IntPtr db,int flags,IntPtr vfs);
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)] private static extern int sqlite3_close(IntPtr db);
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
    private static extern int sqlite3_prepare_v2(IntPtr db,[MarshalAs(UnmanagedType.LPUTF8Str)]string sql,int bytes,out IntPtr stmt,IntPtr tail);
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)] private static extern int sqlite3_step(IntPtr stmt);
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)] private static extern int sqlite3_finalize(IntPtr stmt);
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)] private static extern int sqlite3_column_count(IntPtr stmt);
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)] private static extern IntPtr sqlite3_column_name(IntPtr stmt,int col);
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)] private static extern IntPtr sqlite3_column_text(IntPtr stmt,int col);
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)] private static extern int sqlite3_column_bytes(IntPtr stmt,int col);
    private static InvalidDataException Invalid()=>new("无法只读打开 v2rayN 数据库。请确认使用 Windows 版 v2rayN 7，或稍后重试。");
    private sealed class Row:Dictionary<string,string>
    {
        public Row():base(StringComparer.OrdinalIgnoreCase){}
        internal string Get(string k,string fallback="")=>TryGetValue(k,out string? v)&&v!=""?v:fallback;
        internal bool On(string k)=>Get(k).ToLowerInvariant() is "1" or "true";
        internal JsonObject Extra(string key)=>JsonNode.Parse(Get(key,"{}"))?.AsObject()??new();
    }
    private static IEnumerable<Row> Query(IntPtr db,string sql)
    {
        if(sqlite3_prepare_v2(db,sql,-1,out var stmt,IntPtr.Zero)!=0)throw Invalid();
        try
        {
            int columns=sqlite3_column_count(stmt);
            string[] keys=Enumerable.Range(0,columns).Select(i=>Marshal.PtrToStringUTF8(sqlite3_column_name(stmt,i))??"").ToArray();
            for(int count=0;count<10001;count++)
            {
                int status=sqlite3_step(stmt);
                if(status==101)yield break;
                if(status!=100)throw Invalid();
                var row=new Row();
                for(int i=0;i<columns;i++)
                {
                    var p=sqlite3_column_text(stmt,i);
                    if(p==IntPtr.Zero)continue;
                    var bytes=sqlite3_column_bytes(stmt,i);
                    if(bytes>256000)throw Invalid();
                    row[keys[i]]=Marshal.PtrToStringUTF8(p,bytes)??"";
                }
                yield return row;
            }
            throw new InvalidDataException("本机节点数量过多，请分组导入。");
        }
        finally{sqlite3_finalize(stmt);}
    }
    internal static string FromConfig(string config)
    {
        if(string.IsNullOrEmpty(config)||!Regex.IsMatch(config,@"\A[A-Za-z]:\\"))return "";
        string? root=Path.GetDirectoryName(Path.GetDirectoryName(config));
        return root==null?"":Path.Combine(root,"guiConfigs","guiNDB.db");
    }
    internal static V2Snapshot Read(string path)
    {
        if(!Regex.IsMatch(path,@"\A[A-Za-z]:\\")||!File.Exists(path)||new FileInfo(path).Length>128_000_000)throw Invalid();
        if(sqlite3_open_v2(path,out var db,1,IntPtr.Zero)!=0)
        {
            if(db!=IntPtr.Zero)sqlite3_close(db);
            throw Invalid();
        }
        try
        {
            Query(db,"BEGIN").ToList();
            var groups=new List<V2Group>();
            int skipped=0;
            foreach(var r in Query(db,"SELECT * FROM SubItem ORDER BY Sort"))
            {
                string url=r.Get("Url").Trim();
                if(!SubscriptionClient.ValidUrl(url))url="";
                groups.Add(new(r.Get("Id"),NodeSpec.CleanName(r.Get("Remarks"),"v2rayN 分组 "+(groups.Count+1)),url,
                    r.Get("UserAgent"),r.On("Enabled"),r.Get("PrevProfile"),r.Get("NextProfile"),[]));
            }
            foreach(var r in Query(db,"SELECT * FROM ProfileItem"))
            {
                try
                {
                    var node=ConvertNode(r);
                    var group=groups.FirstOrDefault(g=>g.Key==r.Get("Subid"));
                    if(group==null)
                    {
                        group=new(r.Get("Subid"),"本机未分组","","",true,"","",[]);
                        groups.Add(group);
                    }
                    group.Nodes.Add(node);
                }
                catch{skipped++;}
            }
            return new(groups,skipped);
        }
        finally{sqlite3_close(db);}
    }
    private static Incoming ConvertNode(Row row)
    {
        string proto=row.Get("ConfigType") switch{
            "1"=>"vmess","3"=>"shadowsocks","4"=>"socks","5"=>"vless","6"=>"trojan","10"=>"http",_=>throw Invalid()
        };
        if(row.On("AllowInsecure")||new[]{"Cert","CertSha","EchConfigList","VerifyPeerCertByName","Mldsa65Verify","Ports","Finalmask"}
            .Any(k=>row.Get(k) is not ("" or "{}" or "[]")))throw Invalid();
        var p=row.Extra("ProtoExtra");var t=row.Extra("TransportExtra");
        string P(string name,string fallback="")=>p[name]?.ToString()??fallback;
        string T(string name,string fallback="")=>t[name]?.ToString()??fallback;
        string transport=row.Get("Network","raw");
        if(P("AlterId",row.Get("AlterId","0")) is not ("0" or "")||T("XhttpExtra") is not ("" or "{}"))throw Invalid();
        var item=new NodeSpec(proto,row.Get("Address"),int.Parse(row.Get("Port")),row.Get("Password",row.Get("Id")),
            row.Get("Username"),transport,row.Get("StreamSecurity","none"),row.Get("Sni"),
            T("Host",row.Get("RequestHost")),T("Path",row.Get("Path")),P("Flow",row.Get("Flow")),
            proto=="vmess"?P("VmessSecurity",row.Get("Security","auto")):proto=="shadowsocks"?P("ShadowsocksMethod",row.Get("Security")):"",
            row.Get("Alpn"),row.Get("Fingerprint"),row.Get("PublicKey"),row.Get("ShortId"),transport=="grpc"?T("GrpcMode"):T("XhttpMode"),
            T("RawHeaderType",row.Get("HeaderType","none")),row.Get("SpiderX"),proto=="vless"?P("VlessEncryption","none"):"",
            T("GrpcAuthority")).Checked();
        return new(NodeSpec.CleanName(row.Get("Remarks"),item.Host),item,row.Get("IndexId"));
    }
}
