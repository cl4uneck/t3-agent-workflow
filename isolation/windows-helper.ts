// Compiled locally by Framework csc. One helper per launch owns the only job
// handle. Its status channel lives outside all directories granted to the SID.
export const helperSource = String.raw`
using System;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Diagnostics;
using System.Text;
using System.Threading;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using P = System.IntPtr;

class Launcher {
    const string Kernel = "kernel32.dll";
    [DllImport("userenv.dll", CharSet=CharSet.Unicode)]
    static extern int CreateAppContainerProfile(string name,string display,string description,P caps,int count,out P sid);
    [DllImport("userenv.dll", CharSet=CharSet.Unicode)]
    static extern int DeriveAppContainerSidFromAppContainerName(string name,out P sid);
    [DllImport("userenv.dll", CharSet=CharSet.Unicode)]
    static extern int DeleteAppContainerProfile(string name);
    [DllImport("advapi32.dll")] static extern P FreeSid(P sid);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(P process,int access,out P token);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool GetTokenInformation(P token,int type,P data,int size,out int length);
    [DllImport(Kernel, SetLastError=true)] static extern P CreateJobObjectW(P attributes,P name);
    [DllImport(Kernel, SetLastError=true)] static extern bool SetInformationJobObject(P job,int type,ref JobExtendedLimits data,int size);
    [DllImport(Kernel, SetLastError=true)] static extern bool AssignProcessToJobObject(P job,P process);
    [DllImport(Kernel, SetLastError=true)] static extern bool TerminateJobObject(P job,int code);
    [DllImport(Kernel, SetLastError=true)] static extern bool TerminateProcess(P process,int code);
    [DllImport(Kernel, SetLastError=true)] static extern uint ResumeThread(P thread);
    [DllImport(Kernel, SetLastError=true)] static extern uint WaitForSingleObject(P handle,int ms);
    [DllImport(Kernel, SetLastError=true)] static extern bool GetExitCodeProcess(P process,out int code);
    [DllImport(Kernel)] static extern bool CloseHandle(P handle);
    [DllImport(Kernel, SetLastError=true)] static extern bool InitializeProcThreadAttributeList(P list,int count,int flags,ref P size);
    [DllImport(Kernel, SetLastError=true)] static extern bool UpdateProcThreadAttribute(P list,int flags,P key,P value,P size,P old,P returned);
    [DllImport(Kernel)] static extern void DeleteProcThreadAttributeList(P list);
    [DllImport(Kernel, CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool CreateProcessW(string exe,StringBuilder command,P processAttrs,P threadAttrs,bool inherit,
        int flags,string env,string cwd,ref Startup startup,out Handles handles);

    [StructLayout(LayoutKind.Sequential)]
    struct Startup {
        public int size;
        public P reserved,desktop,title;
        public int x,y,w,h,cols,rows,fill,flags;
        public short show,reservedSize;
        public P reservedData,stdin,stdout,stderr,list;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Handles { public P process,thread; public int pid,tid; }

    [StructLayout(LayoutKind.Sequential)]
    struct JobBasicLimits {
        public long PerProcessUserTimeLimit,PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize,MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass,SchedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct IoCounters {
        public ulong ReadOperationCount,WriteOperationCount,OtherOperationCount;
        public ulong ReadTransferCount,WriteTransferCount,OtherTransferCount;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct JobExtendedLimits {
        public JobBasicLimits BasicLimitInformation;
        public IoCounters IoInfo;
        public UIntPtr ProcessMemoryLimit,JobMemoryLimit,PeakProcessMemoryUsed,PeakJobMemoryUsed;
    }

    static void Check(bool ok,string action) {
        if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(),action+" "+Marshal.GetLastWin32Error());
    }
    static P Zeroed(int size) {
        P data = Marshal.AllocHGlobal(size);
        Marshal.Copy(new byte[size],0,data,size);
        return data;
    }
    static void Verify(P process,SecurityIdentifier expected) {
        P token;
        Check(OpenProcessToken(process,8,out token),"OpenProcessToken");
        P data = Zeroed(4096);
        try {
            int n;
            Check(GetTokenInformation(token,29,data,4096,out n),"TokenIsAppContainer");
            if (Marshal.ReadInt32(data)!=1) throw new Exception("not an AppContainer");
            Check(GetTokenInformation(token,31,data,4096,out n),"TokenAppContainerSid");
            if (!expected.Equals(new SecurityIdentifier(Marshal.ReadIntPtr(data)))) throw new Exception("SID mismatch");
            Check(GetTokenInformation(token,30,data,4096,out n),"TokenCapabilities");
            if (Marshal.ReadInt32(data)!=0) throw new Exception("unexpected capabilities");
        } finally { Marshal.FreeHGlobal(data); CloseHandle(token); }
    }

    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct StreamData {
        public long length;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=296)] public string name;
    }
    [DllImport(Kernel, CharSet=CharSet.Unicode, SetLastError=true)]
    static extern P FindFirstStreamW(string path,int level,out StreamData data,int flags);
    [DllImport(Kernel, CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool FindNextStreamW(P search,out StreamData data);
    [DllImport(Kernel)] static extern bool FindClose(P search);
    static void CheckStreams(string p) {
        StreamData data;
        P search=FindFirstStreamW(p,0,out data,0);
        if(search==(P)(-1)) {
            Check(Marshal.GetLastWin32Error()==38,"enumerate streams");
            return;
        }
        try {
            if(data.name!="::$DATA" || FindNextStreamW(search,out data)) throw new Exception("alternate data stream");
            Check(Marshal.GetLastWin32Error()==38,"stream enumeration");
        } finally { FindClose(search); }
    }
    static void Plain(string p) {
        if ((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0) throw new Exception("reparse point");
    }
    static void Parents(string p) {
        for (;p!=null;p=Path.GetDirectoryName(p)) Plain(p);
    }
    static byte[] Hash(string p) {
        using(var sha=new SHA256CryptoServiceProvider())
        using(var file=File.OpenRead(p)) return sha.ComputeHash(file);
    }
    static void Tree(string src,string dest) {
        Plain(src);
        CheckStreams(src);
        if (Directory.Exists(src)) {
            if (dest!=null) Directory.CreateDirectory(dest);
            foreach(string child in Directory.GetFileSystemEntries(src))
                Tree(child,dest==null ? null : Path.Combine(dest,Path.GetFileName(child)));
        } else if (dest!=null) {
            // Copy only the unnamed data stream. Do not propagate ACLs or ADS.
            byte[] digest;
            using(var sha=new SHA256CryptoServiceProvider())
            using(var input=File.OpenRead(src))
            using(var output=new FileStream(dest,FileMode.CreateNew,FileAccess.Write)) {
                var buffer=new byte[65536];
                int count;
                while((count=input.Read(buffer,0,buffer.Length))>0) {
                    sha.TransformBlock(buffer,0,count,null,0);
                    output.Write(buffer,0,count);
                }
                sha.TransformFinalBlock(buffer,0,0);
                digest=sha.Hash;
            }
            Plain(dest);
            if (!digest.SequenceEqual(Hash(dest))) throw new Exception("copy hash mismatch");
        }
    }
    static void Grant(string dir,SecurityIdentifier sid,FileSystemRights rights) {
        var acl=Directory.GetAccessControl(dir);
        acl.AddAccessRule(new FileSystemAccessRule(sid,rights,InheritanceFlags.ObjectInherit|InheritanceFlags.ContainerInherit,
            PropagationFlags.None,AccessControlType.Allow));
        Directory.SetAccessControl(dir,acl);
    }
    static bool cleanupFailed;
    static void Retry(Action action) {
        for(int i=0;;i++) {
            try { action(); return; }
            // A terminated worker can still have its image mapped briefly. Only
            // cleanup is retried, never the isolated command or its test results.
            catch {
                if(i==24) { cleanupFailed=true; throw; }
                Thread.Sleep(Math.Min(500,75*(i+1)));
            }
        }
    }

    static int remaining;
    static volatile bool overflow,ioError;
    static Thread Drain(Stream pipe,Stream output) {
        var reader=new Thread(delegate() {
            try {
                byte[] buffer=new byte[8192];
                int n;
                while((n=pipe.Read(buffer,0,buffer.Length))>0) {
                    int allowed=Interlocked.Add(ref remaining,-n)+n;
                    if(n>allowed) overflow=true;
                    if(allowed>0) output.Write(buffer,0,Math.Min(n,allowed));
                    if(overflow) return;
                }
            } catch { ioError=true; }
        });
        reader.IsBackground=true;
        reader.Start();
        return reader;
    }

    static string Launch(string exe,string command,string work,int timeout,Process parent,P sid,SecurityIdentifier identity,
                         ulong maxMemoryBytes,uint maxProcesses) {
        int limitSize=Marshal.SizeOf(typeof(JobExtendedLimits));
        if(P.Size!=8 || limitSize!=144) throw new Exception("unexpected job limits layout");
        var limits=new JobExtendedLimits();
        const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE=0x2000;
        const uint JOB_OBJECT_LIMIT_JOB_MEMORY=0x0200;
        const uint JOB_OBJECT_LIMIT_ACTIVE_PROCESS=0x0008;
        limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if(maxMemoryBytes>0) {
            limits.BasicLimitInformation.LimitFlags|=JOB_OBJECT_LIMIT_JOB_MEMORY;
            limits.JobMemoryLimit=(UIntPtr)maxMemoryBytes;
        }
        if(maxProcesses>0) {
            limits.BasicLimitInformation.LimitFlags|=JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            limits.BasicLimitInformation.ActiveProcessLimit=maxProcesses;
        }
        P security=Zeroed(24), handles=Zeroed(16), size=P.Zero;
        Marshal.WriteIntPtr(security,sid);
        InitializeProcThreadAttributeList(P.Zero,2,0,ref size);
        P list=Marshal.AllocHGlobal(size);
        Check(InitializeProcThreadAttributeList(list,2,0,ref size),"attribute list");
        P job=CreateJobObjectW(P.Zero,P.Zero);
        Check(job!=P.Zero,"job");
        Handles child=new Handles();
        using(var stdout=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable))
        using(var stderr=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable))
        try {
            Check(SetInformationJobObject(job,9,ref limits,limitSize),"set job limits");
            var startup=new Startup { size=Marshal.SizeOf(typeof(Startup)),flags=0x100,list=list,
                stdout=stdout.ClientSafePipeHandle.DangerousGetHandle(),stderr=stderr.ClientSafePipeHandle.DangerousGetHandle() };
            Marshal.WriteIntPtr(handles,startup.stdout);
            Marshal.WriteIntPtr(handles,8,startup.stderr);
            Check(UpdateProcThreadAttribute(list,0,(P)0x20002,handles,(P)16,P.Zero,P.Zero),"handle list");
            Check(UpdateProcThreadAttribute(list,0,(P)0x20009,security,(P)24,P.Zero,P.Zero),"security capabilities");
            string env="APPDATA="+work+"\0LOCALAPPDATA="+work+"\0SystemRoot="+Environment.GetEnvironmentVariable("SystemRoot")+
                "\0TEMP="+work+"\0TMP="+work+"\0USERPROFILE="+work+"\0\0";
            Check(CreateProcessW(exe,new StringBuilder(command),P.Zero,P.Zero,true,0x08080404,env,work,ref startup,out child),"CreateProcessW");
            stdout.DisposeLocalCopyOfClientHandle();
            stderr.DisposeLocalCopyOfClientHandle();
            Check(AssignProcessToJobObject(job,child.process),"assign job");
            Verify(child.process,identity);
            if(parent.HasExited) throw new Exception("parent gone");
            var a=Drain(stdout,Console.OpenStandardOutput());
            var b=Drain(stderr,Console.OpenStandardError());
            var clock=Stopwatch.StartNew();
            Check(ResumeThread(child.thread)==1,"resume");
            bool expired=false;
            int code=0;
            while(!overflow && !ioError && !parent.HasExited) {
                long left=timeout-clock.ElapsedMilliseconds;
                if(left<=0) { expired=true; break; }
                uint status=WaitForSingleObject(child.process,(int)Math.Min(left,10));
                if(status==0) { Check(GetExitCodeProcess(child.process,out code),"exit"); break; }
                Check(status==258,"wait");
            }
            Check(TerminateJobObject(job,1),"stop job");
            if(!a.Join(3000) || !b.Join(3000) || ioError || parent.HasExited) throw new Exception("pipe or parent failure");
            return code+" "+(expired?"timeout":overflow?"overflow":"exit")+" 1 0";
        } finally {
            if(child.process!=P.Zero) {
                TerminateProcess(child.process,1);
                WaitForSingleObject(child.process,2000);
                CloseHandle(child.thread); CloseHandle(child.process);
            }
            CloseHandle(job);
            DeleteProcThreadAttributeList(list);
            foreach(P ptr in new[]{security,handles,list}) Marshal.FreeHGlobal(ptr);
        }
    }

    static int Main(string[] args) {
        if(args.Length==2 && args[0]=="--check-tree") {
            try { Parents(args[1]); Tree(args[1],null); return 0; }
            catch { return 1; }
        }
        try {
            string root=args[0], runtime=Path.Combine(root,"runtime");
            var spec=File.ReadAllLines(Path.Combine(root,"request")).Select(line=>
                Encoding.UTF8.GetString(Convert.FromBase64String(line))).ToArray();
            var parent=Process.GetProcessById(int.Parse(spec[0]));
            string work=spec[1], exe=spec[2], command=spec[3];
            int timeout=int.Parse(spec[4]);
            remaining=int.Parse(spec[5]);
            ulong maxMemoryBytes=ulong.Parse(spec[6]);
            uint maxProcesses=uint.Parse(spec[7]);
            Parents(work); Parents(root); Tree(work,null);
            Directory.CreateDirectory(runtime);
            try {
                for(int i=8;i<spec.Length;i+=2) {
                    Parents(spec[i]);
                    Tree(spec[i],spec[i+1]);
                }
                string name="T3Flow."+parent.Id+"."+Guid.NewGuid().ToString("N");
                P created,derived=P.Zero;
                Marshal.ThrowExceptionForHR(CreateAppContainerProfile(name,name,name,P.Zero,0,out created));
                string result;
                try {
                    Marshal.ThrowExceptionForHR(DeriveAppContainerSidFromAppContainerName(name,out derived));
                    var sid=new SecurityIdentifier(derived);
                    if(!sid.Equals(new SecurityIdentifier(created))) throw new Exception("profile mismatch");
                    Grant(runtime,sid,FileSystemRights.ReadAndExecute);
                    var saved=Directory.GetAccessControl(work,AccessControlSections.Access).GetSecurityDescriptorBinaryForm();
                    try {
                        Grant(work,sid,FileSystemRights.Modify);
                        result=Launch(exe,command,work,timeout,parent,derived,sid,maxMemoryBytes,maxProcesses);
                    } finally {
                        Retry(delegate {
                            Parents(work);
                            var acl=new DirectorySecurity();
                            acl.SetSecurityDescriptorBinaryForm(saved,AccessControlSections.Access);
                            Directory.SetAccessControl(work,acl);
                        });
                    }
                } finally {
                    FreeSid(created);
                    if(derived!=P.Zero) FreeSid(derived);
                    Retry(delegate { Marshal.ThrowExceptionForHR(DeleteAppContainerProfile(name)); });
                }
                File.WriteAllText(Path.Combine(root,"status"),result);
            } finally { Retry(delegate { Directory.Delete(runtime,true); }); }
            return 0;
        } catch(Exception e) {
            // The child has no access to this directory. Never parse its stderr as control data.
            File.WriteAllText(Path.Combine(args[0],"failure"),
                (cleanupFailed ? "cleanup" : "isolation_launch")+(e.Message=="alternate data stream" ? " EADS" : " EWIN32_"+e.HResult.ToString("X8")));
            Console.Error.WriteLine(e.ToString());
            return 1;
        }
    }
}
`
