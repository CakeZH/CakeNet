using System.Security.Cryptography.X509Certificates;
namespace FlowRoute;

// Do not take executable paths, daemon sockets, commands or command-line flags from the UI.
internal static class VerifiedPublisher
{
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustFile
    {
        public uint Size;
        public IntPtr FileName,Handle,Subject;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public IntPtr Policy,Client;
        public uint UI,Revocation,Choice;
        public IntPtr File;
        public uint StateAction;
        public IntPtr State,Url;
        public uint Flags,Context;
        public IntPtr SignatureSettings;
    }
    [DllImport("wintrust.dll",ExactSpelling=true)]private static extern int WinVerifyTrust(IntPtr window,ref Guid action,ref TrustData data);
    [DllImport("wintrust.dll",ExactSpelling=true)]private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
    [DllImport("wintrust.dll",ExactSpelling=true)]private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider,uint signer,bool counter,uint index);
    [DllImport("wintrust.dll",ExactSpelling=true)]private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer,uint index);
    internal static bool Matches(FileStream file,string publisher)
    {
        var action=new Guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee");
        var input=new TrustFile{Size=(uint)Marshal.SizeOf<TrustFile>(),FileName=Marshal.StringToCoTaskMemUni(file.Name),
            Handle=file.SafeFileHandle.DangerousGetHandle()};
        // WTD_UI_NONE, WTD_CHOICE_FILE, WTD_STATEACTION_VERIFY. No network requests for
        // certificate metadata. Consult the actual verified signer from WinTrust's state.
        var request=new TrustData{Size=(uint)Marshal.SizeOf<TrustData>(),UI=2,Choice=1,StateAction=1,
            File=Marshal.AllocHGlobal(Marshal.SizeOf<TrustFile>()),Flags=0x1000|0x2000};
        try
        {
            Marshal.StructureToPtr(input,request.File,false);
            if(WinVerifyTrust(new IntPtr(-1),ref action,ref request)!=0||request.State==IntPtr.Zero)return false;
            var provider=WTHelperProvDataFromStateData(request.State);
            if(provider==IntPtr.Zero)return false;
            var signer=WTHelperGetProvSignerFromChain(provider,0,false,0);
            if(signer==IntPtr.Zero)return false;
            var cert=WTHelperGetProvCertFromChain(signer,0);
            if(cert==IntPtr.Zero)return false;
            var context=Marshal.ReadIntPtr(cert,IntPtr.Size);
            if(context==IntPtr.Zero)return false;
            using var leaf=new X509Certificate2(context);
            return leaf.GetNameInfo(X509NameType.SimpleName,false)==publisher;
        }
        finally
        {
            if(request.State!=IntPtr.Zero){request.StateAction=2;WinVerifyTrust(new IntPtr(-1),ref action,ref request);}
            Marshal.FreeHGlobal(request.File);Marshal.FreeCoTaskMem(input.FileName);GC.KeepAlive(file);
        }
    }
}
