namespace FlowRoute;
internal sealed record UserOptions(string Icon="Ink", string Mesh="auto")
{
    private static string FilePath=>Data.FileName("interface.json");
    internal static bool IsIcon(string name)=>name is "Ink" or "Cedar" or "Clay" or "Classic";
    internal static UserOptions Open()
    {
        if(File.Exists(FilePath))try{
            var options=Data.Read<UserOptions>(FilePath);
            if(IsIcon(options.Icon)&&options.Mesh is "auto" or "embedded" or "installed")return options;
        }catch{}
        return new();
    }
    internal UserOptions Save()
    {
        if(!IsIcon(Icon)||Mesh is not ("auto" or "embedded" or "installed"))throw new InvalidDataException("请选择有效选项。");
        Data.Write(FilePath,this);
        return this;
    }
    internal bool Embedded(bool installed,bool active)=>!installed||Mesh=="embedded"||(Mesh=="auto"&&!active);
}
