using System.Windows;
namespace FlowRoute;

internal static class InboxSave
{
    internal static string Destination(string selected)
    {
        const string error="请选择本地可写目录和新文件名。";
        if(!Path.IsPathFullyQualified(selected)||selected.Length<4||selected[1]!=':'||selected[2]!='\\'||
           selected.AsSpan(2).Contains(':')||!MeshFiles.SafeName(Path.GetFileName(selected))||
           Path.GetFullPath(selected)!=selected||new DriveInfo(Path.GetPathRoot(selected)!).DriveType!=DriveType.Fixed)
            throw new InvalidDataException(error);
        for(var item=Path.GetDirectoryName(selected);item!=null;item=Path.GetDirectoryName(item))
            if((File.GetAttributes(item)&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException(error);
        if(Path.GetExtension(selected).ToLowerInvariant() is ".url" or ".lnk" or ".website" or ".scf" or ".library-ms")
            throw new InvalidDataException("不能保存为系统快捷方式，请另选文件名。");
        if(File.Exists(selected)||Directory.Exists(selected))throw new InvalidDataException("文件已存在，请换一个名称。");
        return selected;
    }

    internal static async Task Store(string path,long expected,Func<Stream,Task> copy)
    {
        var output=Destination(path);
        var temp=Path.Combine(Path.GetDirectoryName(output)!,".cakenet-"+Data.Id()+".part");
        bool created=false;
        try{
            using(var file=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None,65536))
            {
                created=true;
                await copy(file);
                if(file.Length!=expected)throw new IOException();
                file.Flush(true);
            }
            // Attach the Internet zone marker before making a received file visible.
            File.WriteAllText(temp+":Zone.Identifier","[ZoneTransfer]\r\nZoneId=3\r\n",Encoding.ASCII);
            File.Move(temp,output,false);
            created=false;
        }
        finally{if(created)try{File.Delete(temp);}catch{}}
    }
}

internal sealed partial class InboxWindow:Window
{
    private readonly EmbeddedTailscale link;
    private bool busy;
    internal InboxWindow(Window parent,EmbeddedTailscale provider,ReceivedFile[] items)
    {
        InitializeComponent();
        Owner=parent;Icon=parent.Icon;link=provider;
        foreach(var item in items)list.Items.Add(item);
        list.SelectionChanged+=(_,_)=>SetBusy(busy);
        Closing+=(_,e)=>{if(busy)e.Cancel=true;};
        save.Click+=async(_,_)=>await MoveFile(true);
        remove.Click+=async(_,_)=>await MoveFile(false);
        SetBusy(false);
    }
    private void SetBusy(bool value)
    {
        busy=value;exit.IsEnabled=list.IsEnabled=!value;
        save.IsEnabled=remove.IsEnabled=!value&&list.SelectedItem is ReceivedFile;
    }
    private async Task MoveFile(bool keep)
    {
        if(busy||list.SelectedItem is not ReceivedFile f)return;
        SetBusy(true);
        bool copied=false;
        try{
            if(keep)
            {
                var picker=new Microsoft.Win32.SaveFileDialog{Title="保存收到的文件",AddToRecent=false,CreatePrompt=false,OverwritePrompt=false,
                    CheckPathExists=true,AddExtension=false,DereferenceLinks=false,FileName=f.Name,Filter="文件|*.*"};
                if(picker.ShowDialog(this)!=true)return;
                hint.Text="正在保存…";
                await InboxSave.Store(picker.FileName,f.Size,target=>link.Fetch(f,target));
                copied=true;
            }
            else if(MessageBox.Show(this,"从收件箱永久删除「"+f.Name+"」？","CakeNet",MessageBoxButton.OKCancel,MessageBoxImage.Warning,MessageBoxResult.Cancel)!=MessageBoxResult.OK)return;
            await link.Remove(f);
            list.Items.Remove(f);
            hint.Text=list.Items.Count==0?"收件箱已清空。":keep?"文件已保存。":"已删除选中的文件。";
        }
        catch(InvalidDataException e){hint.Text=e.Message;}
        catch{hint.Text=copied?"已保存，未能移除收件箱副本。请刷新后核对。":"操作未完成。请检查连接或选择本机 NTFS 目录。";}
        finally{SetBusy(false);}
    }
}
