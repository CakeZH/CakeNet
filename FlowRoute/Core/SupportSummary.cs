using System.Reflection;

namespace FlowRoute;

// This is an allowlist of coarse facts, never a dump of a log, config, device
// name, address or exception. The desktop displays the exact text before copy.
internal static class SupportSummary
{
    internal static readonly string Version=typeof(SupportSummary).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];

    internal static string Describe(bool ready,bool held,bool selective,bool hasNode,
        bool conflict,bool embedded,string? browser)
    {
        string web=System.Version.TryParse(browser?.Split(' ')[0],out var v)&&v.Major>0
            ?"WebView2 "+v.Major.ToString(CultureInfo.InvariantCulture):"WebView2";
        string os=OperatingSystem.IsWindowsVersionAtLeast(10,0,22000)?"Windows 11":"Windows 10";
        string status=held?"外联已暂停":ready?"代理已开启":"代理已关闭";
        string preflight=held?"需恢复连接":ready?"开启时已通过":conflict?"暂不满足开启条件":"未发现已知冲突";
        return string.Join(Environment.NewLine,
            "CakeNet "+Version+" · "+os+" x64 · "+web,
            "代理状态　"+status,
            "代理范围　"+(selective?"按需代理":"全部代理"),
            "所选节点　"+(hasNode?"已选择":"未选择可用节点"),
            "网络检查　"+preflight,
            "内置互联　"+(embedded?"运行中":"未运行"));
    }
}
