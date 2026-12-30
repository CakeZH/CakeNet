namespace FlowRoute;
internal sealed record UserOptions(string Icon="Ink")
{
    private static string FilePath=>Data.FileName("interface.json");
    internal static bool IsIcon(string name)=>name is "Ink" or "Cedar" or "Clay" or "Classic";
    internal static UserOptions Open()
    {
        if(File.Exists(FilePath))try{
            var options=Data.Read<UserOptions>(FilePath);
            if(IsIcon(options.Icon))return options;
        }catch{}
        return new();
    }
    internal UserOptions Save()
    {
        if(!IsIcon(Icon))throw new InvalidDataException("请选择有效选项。");
        Data.Write(FilePath,this);
        return this;
    }
}
