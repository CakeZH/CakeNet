using System.Windows;
using Microsoft.Win32.SafeHandles;
namespace FlowRoute;

internal static class MeshFiles
{
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle,StringBuilder path,uint length,uint flags);
    internal static bool SafeName(string name)=>name.Length is >0 and <=255&&name is not ("." or ".." or "-")&&
        name.IndexOfAny(Path.GetInvalidFileNameChars())<0&&name.Trim()==name&&!name.EndsWith('.')&&
        !name.Any(c=>char.IsControl(c)||CharUnicodeInfo.GetUnicodeCategory(c)==UnicodeCategory.Format);
    internal static FileStream LocalFile(string path)
    {
        const string message="请选择本地普通文件。网络路径、快捷方式和链接不用于传输。";
        if(!Path.IsPathFullyQualified(path)||path.Length<4||path[1]!=':'||path[2]!='\\'||path.AsSpan(2).Contains(':')||
            !SafeName(Path.GetFileName(path))||Path.GetExtension(path).ToLowerInvariant() is ".lnk" or ".url" or ".website")
            throw new InvalidDataException(message);
        var full=Path.GetFullPath(path);
        if(full!=path||new DriveInfo(Path.GetPathRoot(full)!).DriveType is not (DriveType.Fixed or DriveType.Removable))
            throw new InvalidDataException(message);
        for(string? item=full;item!=null;item=Path.GetDirectoryName(item))
        {
            var attributes=File.GetAttributes(item);
            if((attributes&(FileAttributes.ReparsePoint|FileAttributes.Offline|FileAttributes.Device))!=0||
                item==full&&(attributes&FileAttributes.Directory)!=0)throw new InvalidDataException(message);
        }
        var stream=new FileStream(full,FileMode.Open,FileAccess.Read,FileShare.Read,65536,
            FileOptions.Asynchronous|FileOptions.SequentialScan);
        try
        {
            // Verify the opened object as well as its path. Keep the same handle for the
            // entire confirmation and upload to avoid silently following a replaced link.
            var resolved=new StringBuilder(32768);
            uint length=GetFinalPathNameByHandle(stream.SafeFileHandle,resolved,(uint)resolved.Capacity,0);
            if(length==0||length>=resolved.Capacity||
                !resolved.ToString().Equals(@"\\?\"+full,StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException(message);
            return stream;
        }
        catch{stream.Dispose();throw;}
    }
}

// This confirmation belongs to the native host. The HTML surface cannot provide a
// file path, bypass the file picker, inspect file contents or authorize a send.
internal sealed partial class SendWindow:Window
{
    private readonly CancellationTokenSource stop=new();
    private readonly MeshManager mesh;
    private readonly FileStream source;
    private readonly string key;
    private bool running;
    internal bool Sent{get;private set;}
    internal SendWindow(Window parent,MeshManager manager,string peerKey,MeshPeer peer,FileStream file,bool embedded=false)
    {
        InitializeComponent();
        Owner=parent;Icon=parent.Icon;key=peerKey;mesh=manager;source=file;
        if(embedded)hint.Text="请核对设备和文件。接收端若使用 CakeNet，请先开启接收。中途停止会断开内置连接。";
        recipient.Text=peer.Name+"  ·  "+peer.Platform;
        address.Text=peer.Address;
        fileName.Text=Path.GetFileName(file.Name);
        fileSize.Text=file.Length>=1048576?$"{file.Length/1048576d:N1} MB  ·  {file.Length:N0} 字节":$"{file.Length:N0} 字节";
        Loaded+=(_,_)=>cancel.Focus();
        Closing+=(_,e)=>{if(running){e.Cancel=true;Cancel();}};
        Closed+=(_,_)=>stop.Dispose();
        PreviewKeyDown+=(_,e)=>{if(e.Key==System.Windows.Input.Key.Escape){e.Handled=true;Cancel();}};
        cancel.Click+=(_,_)=>Cancel();
        send.Click+=async(_,_)=>await Deliver();
    }
#if DEBUG
    internal bool SavePreview(string destination)
    {
        const int width=460;
        panel.Measure(new Size(width,double.PositiveInfinity));
        int height=(int)Math.Ceiling(panel.DesiredSize.Height);
        panel.Arrange(new Rect(0,0,width,height));
        panel.UpdateLayout();
        const double scale=1.5;
        var surface=new System.Windows.Media.Imaging.RenderTargetBitmap((int)Math.Ceiling(width*scale),
            (int)Math.Ceiling(height*scale),96*scale,96*scale,System.Windows.Media.PixelFormats.Pbgra32);
        surface.Render(panel);
        var png=new System.Windows.Media.Imaging.PngBitmapEncoder();
        png.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(surface));
        using(var result=File.Create(destination))png.Save(result);
        return !send.IsDefault&&send.IsEnabled&&cancel.IsEnabled&&source.Position==0&&!Sent&&
            recipient.Text.Contains("工作室 Mac")&&fileName.Text=="旅行清单.txt"&&address.Text=="100.101.34.52";
    }
    internal void PreviewClick(bool allow)=>(allow?send:cancel).RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Button.ClickEvent));
#endif
    private void Cancel()
    {
        if(!running){Close();return;}
        stop.Cancel();cancel.IsEnabled=false;hint.Text="正在停止传输…";
    }
    private async Task Deliver()
    {
        if(running||!send.IsEnabled)return;
        running=true;send.IsEnabled=false;cancel.Content="停止发送";bar.Visibility=Visibility.Visible;
        hint.Text="正在重新核对设备…";
        var progress=new Progress<long>(n=>{
            if(!running||stop.IsCancellationRequested)return;
            bar.Value=source.Length==0?1:Math.Min(1,(double)n/source.Length);
            hint.Text=n>=source.Length?"已交给 Tailscale，正在等待传输结果…":$"正在传输   {bar.Value:P0}";
        });
        try
        {
            await mesh.Send(key,Path.GetFileName(source.Name),source,progress,stop.Token);
            Sent=true;
        }
        catch
        {
            hint.Text=stop.IsCancellationRequested?"已请求停止。已送达的数据无法撤回，请在对方设备核对。":
                "未确认送达。请核对设备是否在线、路由和 Taildrop 权限，再到接收端检查。";
        }
        finally
        {
            running=false;
            if(Sent)Close();
            else{cancel.Content="关闭";cancel.IsEnabled=true;send.Visibility=Visibility.Collapsed;}
        }
    }
}
