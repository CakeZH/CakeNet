using System.Buffers;
namespace FlowRoute;

internal sealed record Head(string Text,byte[] Rest)
{
    internal static async Task<Head> Read(Stream stream,CancellationToken token)
    {
        byte[] buf=ArrayPool<byte>.Shared.Rent(32768);
        try
        {
            int pos=0;
            while(pos<32768)
            {
                int n=await stream.ReadAsync(buf.AsMemory(pos,Math.Min(4096,32768-pos)),token);
                if(n==0) throw new EndOfStreamException();
                int end=pos+n;
                for(int i=Math.Max(0,pos-3);i<=end-4;i++)
                    if(buf[i]==13 && buf[i+1]==10 && buf[i+2]==13 && buf[i+3]==10)
                        return new(Encoding.Latin1.GetString(buf,0,i),buf[(i+4)..end]);
                pos=end;
            }
            throw new InvalidDataException("请求头过大。");
        }
        finally { ArrayPool<byte>.Shared.Return(buf,true); }
    }
}
internal sealed record ProxyRequest(string Host,int Port,bool Tunnel,string Method,Uri Uri,string Fields,long Length,bool Expect)
{
    internal static ProxyRequest Parse(Head head)
    {
        var lines=head.Text.Split("\r\n");
        if(lines.Any(l=>l.Any(c=>c<32 && c!=9 || c==127))) throw new InvalidDataException();
        var first=lines[0].Split(' ');
        if(first.Length!=3 || first[2] is not ("HTTP/1.0" or "HTTP/1.1") || !Regex.IsMatch(first[0],@"^[A-Z-]{1,32}$")) throw new InvalidDataException();
        bool connect=first[0]=="CONNECT";
        if(first[1].Any(c=>c=='\\'||c<33||c>126)||first[1].Contains('#')) throw new InvalidDataException();
        if(connect && (!Regex.IsMatch(first[1],@"\A(?:\[[\da-fA-F:]+\]|[A-Za-z0-9._-]+):\d{1,5}\z"))) throw new InvalidDataException();
        if(!Uri.TryCreate(connect?"http://"+first[1]:first[1],UriKind.Absolute,out var uri) ||
            uri.Scheme!="http"||uri.UserInfo.Length!=0||uri.Port<1||uri.Host.Length==0) throw new InvalidDataException();
        string host=Targets.Host(uri.IdnHost);
        var fields=new StringBuilder();
        long? length=null;
        bool expect=false;
        foreach(var line in lines.Skip(1))
        {
            int sep=line.IndexOf(':');
            if(sep<1 || !Regex.IsMatch(line[..sep],@"^[A-Za-z0-9!#$%&'*+.^_~|-]+$")) throw new InvalidDataException();
            string key=line[..sep].ToLowerInvariant(),value=line[(sep+1)..].Trim();
            switch(key)
            {
                case "host": case "proxy-authorization": case "proxy-connection": case "connection":
                case "keep-alive": case "upgrade": case "te": case "trailer": break;
                case "transfer-encoding": throw new NotSupportedException("暂不支持分块上传。");
                case "content-length":
                    if(length!=null || !long.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out var len)) throw new InvalidDataException();
                    length=len;fields.Append("Content-Length: ").Append(len).Append("\r\n");break;
                case "expect":
                    if(!value.Equals("100-continue",StringComparison.OrdinalIgnoreCase)) throw new NotSupportedException();
                    expect=true;break;
                default: fields.Append(line).Append("\r\n"); break;
            }
        }
        if(connect && length is >0) throw new InvalidDataException();
        return new(host,uri.Port,connect,first[0],uri,fields.ToString(),length??0,expect);
    }
    internal byte[] Serialize(bool absolute)
    {
        string host=Host.Contains(':')?"["+Host+"]":Host;
        if(Port!=80) host+=":"+Port;
        string path=Uri.PathAndQuery;
        string request=Method+" "+(absolute?"http://"+host:"")+path+" HTTP/1.1\r\nHost: "+host+"\r\n"+Fields+"Connection: close\r\n\r\n";
        return Encoding.Latin1.GetBytes(request);
    }
    internal async Task WriteBody(Stream source,Stream destination,byte[] early,CancellationToken token)
    {
        int written=(int)Math.Min(Length,early.Length);
        if(written>0) await destination.WriteAsync(early.AsMemory(0,written),token);
        if(Length<=written) return;
        if(Expect) await source.WriteAsync("HTTP/1.1 100 Continue\r\n\r\n"u8.ToArray(),token);
        long left=Length-written;
        var buf=ArrayPool<byte>.Shared.Rent(16384);
        try
        {
            while(left>0)
            {
                int count=await source.ReadAsync(buf.AsMemory(0,(int)Math.Min(left,buf.Length)),token);
                if(count==0) throw new EndOfStreamException();
                await destination.WriteAsync(buf.AsMemory(0,count),token);
                left-=count;
            }
        }
        finally { ArrayPool<byte>.Shared.Return(buf,true); }
    }
}
