using System.Windows;

namespace FlowRoute;

internal sealed partial class Desktop
{
    private static string ForwardNotice(SshProfile? profile)
    {
        if(profile==null||!profile.Forwards)return "";
        string note="此命令保留 -"+profile.Flags+"。";
        if(profile.Flags.Contains('A'))note+="远端可能借用 Mac 的 SSH 身份进行认证。";
        if(profile.Flags.Contains('X')||profile.Flags.Contains('Y'))note+="远端可能访问 Mac 的 X11 图形会话和输入。";
        return "\n\n"+note+"请只对可信服务器启用。";
    }

    private async Task<object?> ProfileAction(string action,JsonElement args,string key,Action check)
    {
        // Local settings are available even before signing in to tsnet.
        // A DNS result never starts the bridge or grants access to a Mac.
        if(!BuiltIn||!Devices.Matches(key)||app.Link.SharingSsh)throw new InvalidOperationException("请先停止内网 SSH 并刷新本页。");
        string Field(string name)=>args.TryGetProperty(name,out var field)&&field.ValueKind==JsonValueKind.String?field.GetString()??"":"";
        string id=Field("profile");
        bool Confirm(string title,string text)=>MessageBox.Show(this,text,"CakeNet  ·  "+title,MessageBoxButton.OKCancel,
            MessageBoxImage.Warning,MessageBoxResult.Cancel)==MessageBoxResult.OK;
        void Verify()
        {
            check();
            if(!BuiltIn||!Devices.Matches(key)||app.Link.SharingSsh)throw new InvalidOperationException("设备状态已变化，请刷新。");
        }
        if(action=="ssh-save")
        {
            if(SshProfiles.View()!=null)throw new InvalidOperationException("已有一条命令。请先删除旧命令。");
            var parsed=SshProfile.Parse(Field("command"));
            if(!Confirm("加密保存 SSH 命令",parsed.Login+"@"+parsed.Host+
                "\n\n只在当前 Windows 账户保存一条连接。不会执行命令、解析域名或开启远程访问。"))return null;
            Verify();
            SshProfiles.Save(parsed);
        }
        else if(action=="ssh-forget")
        {
            if(!Confirm("删除 SSH 命令","确定删除本机保存的 SSH 命令和内网地址吗？Mac 上的密钥和 SSH 配置不受影响。"))return null;
            Verify();
            SshProfiles.Forget(id);
        }
        else
        {
            var profile=SshProfiles.Get(id);
            if(action=="ssh-original")
            {
                if(!Confirm("复制原始命令",profile.Login+"@"+profile.Host+
                    "\n\n原命令会直接连接服务器，不经过 CakeNet 的内网 SSH 通道。剪贴板会包含完整账号和地址。"+ForwardNotice(profile)))return null;
                Verify();
                Clipboard.SetDataObject(SshCommand.ForClipboard(SshProfiles.Get(id).Original()),true);
                return true;
            }
            if(SshRoute.IsHost(profile.Host))throw new InvalidOperationException("这条命令已经使用内网 IPv4。");
            string address;
            if(action=="ssh-lookup")
            {
                bool cached=app.Active;
                string mode=cached?"代理已开启，只检查 Windows 本机 DNS 缓存，不发送 DNS 请求。":
                    "将通过当前 Windows 网络的 DNS 查询此域名。请确认已连接服务器所在的可信内网。";
                if(!Confirm("获取内网地址",profile.Host+"\n\n"+mode+"\n不会发送用户名、登录服务器或开启 SSH。"))return null;
                Verify();
                if(cached!=app.Active)throw new InvalidOperationException("代理状态已变化，请重试。");
                address=await SshLookup.Resolve(profile,cached);
            }
            else if(action=="ssh-pin")address=SshRoute.Check(Field("address").Trim());
            else throw new InvalidOperationException("此操作不可用。");
            Verify();
            var next=profile.Pin(address);
            if(!Confirm("核对内网地址",profile.Host+"  →  "+next.Address+":22\n\n"+
                (profile.Address!=""&&profile.Address!=next.Address?"地址已变化，请先向管理员核实。\n":"")+
                "请核实这是获准使用的服务器。保存后只使用该地址，连接前仍需确认 Mac 和网络路径。"))return null;
            Verify();
            SshProfiles.Save(next,id);
        }
        return await Links();
    }
}
