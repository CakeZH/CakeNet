using System.Buffers.Binary;
using System.Security.Cryptography;

namespace FlowRoute;

// An unprivileged, single-question DNS client. No system resolution, search
// suffixes, EDNS, recursive CNAME requests, username or DNS cache writes.
internal static class SshDnsWire
{
    internal const int MaxReply=8192;
    private static InvalidDataException Invalid()=>new("内网 DNS 的回复不完整或与查询不符，未使用该地址。");
    private static InvalidDataException NoAddress()=>new("内网 DNS 没有返回该域名的地址。请确认网络和域名。");
    internal static byte[] Request(string host,ushort id)
    {
        if(SshProfile.CheckHost(host)!=host||SshRoute.IsHost(host))throw Invalid();
        // 2 byte TCP length followed by one IN/A query with recursion desired.
        byte[] query=new byte[2+12+host.Length+2+4];
        BinaryPrimitives.WriteUInt16BigEndian(query,(ushort)(query.Length-2));
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(2),id);
        query[4]=1;
        query[7]=1;
        int offset=14;
        foreach(string part in host.Split('.'))
        {
            if(part.Length is <1 or >63)throw Invalid();
            query[offset++]=(byte)part.Length;
            offset+=Encoding.ASCII.GetBytes(part,query.AsSpan(offset));
        }
        query[^3]=query[^1]=1;
        return query;
    }
    private sealed class Message(byte[] data)
    {
        private readonly HashSet<int> labels=[];
        private int offset;
        private ushort Number()
        {
            if(offset+2>data.Length)throw Invalid();
            var value=BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(offset));
            offset+=2;
            return value;
        }
        private string Name()
        {
            // A compression pointer may only reference a known prior label.
            // Untrusted offsets never drive recursion or unbounded allocation.
            int pos=offset,resume=-1,jumps=0;
            var name=new StringBuilder();
            while(pos<data.Length)
            {
                int start=pos;
                byte length=data[pos++];
                if((length&0xC0)==0xC0)
                {
                    if(pos>=data.Length||++jumps>16)throw Invalid();
                    int target=((length&63)<<8)|data[pos++];
                    if(target>=start||!labels.Contains(target))throw Invalid();
                    labels.Add(start);
                    if(resume<0)resume=pos;
                    pos=target;
                    continue;
                }
                labels.Add(start);
                if(length==0)
                {
                    offset=resume<0?pos:resume;
                    return name.ToString().ToLowerInvariant();
                }
                if(length>63||pos+length>data.Length)throw Invalid();
                if(name.Length!=0)name.Append('.');
                if(name.Length+length>253)throw Invalid();
                for(int n=0;n<length;n++)
                {
                    char c=(char)data[pos++];
                    if(!char.IsAsciiLetterOrDigit(c)&&c!='-'&&c!='_')throw Invalid();
                    name.Append(c);
                }
            }
            throw Invalid();
        }
        // Authority and glue may point into opaque RDATA from another
        // non-answer (e.g. the name supplied by an NS record). Check framing
        // but never dereference those pointers or use them for the answer.
        private void SkipOwner()
        {
            int start=offset;
            while(offset<data.Length&&offset-start<255)
            {
                int length=data[offset++];
                if(length==0)return;
                if((length&0xc0)==0xc0)
                {
                    if(offset>=data.Length)throw Invalid();
                    int target=((length&63)<<8)|data[offset];
                    if(target<12||target>=offset-1)throw Invalid();
                    offset++;
                    return;
                }
                if(length>63||offset+length>data.Length)throw Invalid();
                offset+=length;
            }
            throw Invalid();
        }
        internal string Answer(string host,ushort id)
        {
            if(data.Length is <12 or >MaxReply||Number()!=id)throw Invalid();
            int flags=Number();
            if((flags&0xFA40)!=0x8000||Number()!=1)throw Invalid();
            int answers=Number(),total=answers+Number()+Number();
            if(total>96||Name()!=host||Number()!=1||Number()!=1)throw Invalid();
            if((flags&15)!=0||answers==0)throw NoAddress();
            List<SshLookup.Answer> records=[];
            for(int n=0;n<total;n++)
            {
                string owner="";
                if(n<answers)owner=Name();else SkipOwner();
                int kind=Number(),family=Number();
                offset+=4; // TTL. This operation never caches records.
                int size=Number(),end=offset+size;
                if(end>data.Length)throw Invalid();
                // Additional or authority records cannot supply a destination.
                if(n<answers)
                {
                    if(family!=1||owner.Length==0)throw Invalid();
                    if(kind==1&&size==4)records.Add(new(owner,new IPAddress(data.AsSpan(offset,4)).ToString()));
                    else if(kind==5)
                    {
                        string alias=Name();
                        if(offset!=end||alias.Length==0||IPAddress.TryParse(alias,out _))throw Invalid();
                        records.Add(new(owner,alias,true));
                    }
                    else throw Invalid();
                }
                offset=end;
            }
            if(offset!=data.Length)throw Invalid();
            return SshLookup.Select(host,records,false);
        }
    }
    internal static string Answer(byte[] data,string host,ushort id)=>new Message(data).Answer(host,id);
    internal static async Task<string> Exchange(Stream stream,string host,CancellationToken token)
    {
        ushort id=(ushort)RandomNumberGenerator.GetInt32(65536);
        await stream.WriteAsync(Request(host,id),token).ConfigureAwait(false);
        byte[] prefix=new byte[2];
        await stream.ReadExactlyAsync(prefix,token).ConfigureAwait(false);
        int size=BinaryPrimitives.ReadUInt16BigEndian(prefix);
        if(size is <12 or >MaxReply)throw Invalid();
        var body=new byte[size];
        await stream.ReadExactlyAsync(body,token).ConfigureAwait(false);
        return Answer(body,host,id);
    }
}
