using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Threading;

class PatchDef
{
    public string Name;
    public uint Rva;
    public byte[] Patch;
    public byte[] Original;

    public PatchDef(string name, uint rva, string patchHex, string originalHex)
    {
        Name = name;
        Rva = rva;
        Patch = Hex(patchHex);
        Original = Hex(originalHex);
    }

    public static byte[] Hex(string s)
    {
        s = s.Replace(" ", "");
        byte[] b = new byte[s.Length / 2];
        for (int i = 0; i < b.Length; i++)
            b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
        return b;
    }
}

class TargetFile
{
    public string FullPath;
    public string RelativePath;
    public List<PatchDef> Patches = new List<PatchDef>();
    public bool Critical;
}

class PEInfo
{
    byte[] data;
    uint peOff;
    ushort numSections;
    ushort optSize;
    uint optOff;

    struct Sec { public uint VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData; }
    List<Sec> sections = new List<Sec>();

    public PEInfo(string path)
    {
        data = File.ReadAllBytes(path);
        if (data.Length < 0x40 || data[0] != 0x4D || data[1] != 0x5A)
            throw new Exception("Not a PE file: " + path);
        peOff = BitConverter.ToUInt32(data, 0x3C);
        if (peOff + 0x18 > data.Length || data[peOff] != 0x50 || data[peOff + 1] != 0x45)
            throw new Exception("Bad PE header: " + path);
        numSections = BitConverter.ToUInt16(data, (int)(peOff + 6));
        optSize = BitConverter.ToUInt16(data, (int)(peOff + 20));
        optOff = peOff + 24;
        uint secOff = optOff + optSize;
        for (int i = 0; i < numSections; i++)
        {
            uint o = secOff + (uint)(i * 40);
            if (o + 40 > data.Length) break;
            Sec s = new Sec();
            s.VirtualSize = BitConverter.ToUInt32(data, (int)o + 8);
            s.VirtualAddress = BitConverter.ToUInt32(data, (int)o + 12);
            s.SizeOfRawData = BitConverter.ToUInt32(data, (int)o + 16);
            s.PointerToRawData = BitConverter.ToUInt32(data, (int)o + 20);
            sections.Add(s);
        }
    }

    public byte[] Data { get { return data; } }

    public uint RvaToOffset(uint rva)
    {
        foreach (Sec s in sections)
        {
            uint size = Math.Max(s.VirtualSize, s.SizeOfRawData);
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + size)
                return s.PointerToRawData + (rva - s.VirtualAddress);
        }
        return 0xFFFFFFFF;
    }

    public static bool StartsWith(byte[] buf, int off, byte[] pattern)
    {
        if (off < 0 || off + pattern.Length > buf.Length) return false;
        for (int i = 0; i < pattern.Length; i++)
            if (buf[off + i] != pattern[i]) return false;
        return true;
    }
}

class WorkItem
{
    public TargetFile Target;
    public PEInfo PE;
    public List<PatchDef> Missing = new List<PatchDef>();
    public bool Unknown;
    public bool NeedsPatch { get { return Missing.Count > 0; } }
}

class Program
{
    const string AppVersion = "HideMuMu v1.0";
    const string DefaultInstall = @"C:\Program Files\Netease\MuMu Player 12";

    static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        bool restore = Has(args, "--restore");
        string installDir = GetArg(args, "--dir");

        try
        {
            Console.WriteLine(AppVersion + " - MuMu Player 12 清理补丁");
            Console.WriteLine("=====================================");
            if (!IsAdmin())
            {
                Console.WriteLine("[错误] 需要管理员权限。请右键“以管理员身份运行”。");
                Pause();
                return 1;
            }

            if (string.IsNullOrEmpty(installDir)) installDir = FindInstallDir();
            if (string.IsNullOrEmpty(installDir) || !Directory.Exists(installDir))
            {
                Console.WriteLine("[错误] 找不到 MuMu Player 12 安装目录，请用 --dir 指定。");
                Pause();
                return 1;
            }
            installDir = Path.GetFullPath(installDir);
            Console.WriteLine("安装目录: " + installDir);
            Console.WriteLine("备份方式: 原目录同名 .bak 文件");

            List<TargetFile> targets = BuildTargets(installDir);
            if (targets.Count == 0)
            {
                Console.WriteLine("[错误] 没有找到任何目标 exe。");
                Pause();
                return 1;
            }

            if (restore) return Restore(targets);

            bool hasUnknown, needPatch;
            List<WorkItem> work = Scan(targets, out hasUnknown, out needPatch);

            if (hasUnknown)
            {
                Console.WriteLine("[提示] 存在未知版本/缺失文件。为避免破坏，未修改。");
                Pause();
                return 2;
            }

            if (needPatch)
            {
                if (Apply(work) > 0)
                {
                    Pause();
                    return 1;
                }
            }
            else
            {
                Console.WriteLine("[提示] 所有目标已是修补状态，无需修改。");
            }

            CleanCaches();

            Console.WriteLine("全部完成。");
            Pause();
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine("[异常] " + ex.Message);
            Console.WriteLine(ex.ToString());
            Pause();
            return 1;
        }
    }

    static List<WorkItem> Scan(List<TargetFile> targets, out bool hasUnknown, out bool needPatch)
    {
        hasUnknown = false;
        needPatch = false;
        List<WorkItem> list = new List<WorkItem>();
        foreach (TargetFile t in targets)
        {
            WorkItem w = new WorkItem();
            w.Target = t;
            list.Add(w);
            if (!File.Exists(t.FullPath))
            {
                Console.WriteLine("[缺失] " + t.RelativePath);
                if (t.Critical) hasUnknown = true;
                continue;
            }
            w.PE = new PEInfo(t.FullPath);
            byte[] buf = w.PE.Data;
            int patched = 0;
            foreach (PatchDef p in t.Patches)
            {
                uint off = w.PE.RvaToOffset(p.Rva);
                if (off == 0xFFFFFFFF)
                {
                    Console.WriteLine("  [未知] " + p.Name + " RVA 0x" + p.Rva.ToString("X") + " 不在节区中");
                    w.Unknown = true;
                    continue;
                }
                if (PEInfo.StartsWith(buf, (int)off, p.Patch)) { patched++; continue; }
                if (PEInfo.StartsWith(buf, (int)off, p.Original)) { w.Missing.Add(p); continue; }
                Console.WriteLine("  [未知] " + p.Name + " RVA 0x" + p.Rva.ToString("X") + " 字节不匹配（可能版本不同）");
                w.Unknown = true;
            }
            string state;
            if (w.Unknown) { state = "未知版本/部分不匹配"; hasUnknown = true; }
            else if (w.Missing.Count == 0) state = "已修补";
            else if (patched == 0) state = "待修补";
            else state = "部分修补";
            if (w.Missing.Count > 0) needPatch = true;
            Console.WriteLine("[" + state + "] " + t.RelativePath + " (" + patched + "/" + t.Patches.Count + " 已修补)");
        }
        return list;
    }

    static int Apply(List<WorkItem> work)
    {
        bool any = false;
        foreach (WorkItem w in work) if (w.NeedsPatch) { any = true; break; }
        if (!any) return 0;

        StopMuMu();

        int ok = 0, fail = 0;
        foreach (WorkItem w in work)
        {
            if (!w.NeedsPatch) continue;
            TargetFile t = w.Target;
            try
            {
                string bp = t.FullPath + ".bak";
                if (!File.Exists(bp))
                {
                    File.Copy(t.FullPath, bp, false);
                    Console.WriteLine("[备份] " + t.RelativePath + " -> " + bp);
                }
                else Console.WriteLine("[备份] 已存在，保留原备份: " + bp);
            }
            catch (Exception ex)
            {
                Console.WriteLine("[失败] 备份 " + t.RelativePath + ": " + ex.Message);
                fail++;
                continue;
            }

            byte[] buf = w.PE.Data;
            List<PatchDef> applied = new List<PatchDef>();
            foreach (PatchDef p in w.Missing)
            {
                uint off = w.PE.RvaToOffset(p.Rva);
                if (off == 0xFFFFFFFF) continue;
                if (!PEInfo.StartsWith(buf, (int)off, p.Original))
                {
                    Console.WriteLine("  [未知] " + p.Name + "，跳过该补丁");
                    continue;
                }
                Buffer.BlockCopy(p.Patch, 0, buf, (int)off, p.Patch.Length);
                applied.Add(p);
                Console.WriteLine("  [补丁] " + p.Name + " @ RVA 0x" + p.Rva.ToString("X"));
            }
            if (applied.Count == 0)
            {
                Console.WriteLine("[跳过] " + t.RelativePath + " 没有可应用的补丁");
                fail++;
                continue;
            }

            string tmp = t.FullPath + ".patchtmp";
            try
            {
                File.WriteAllBytes(tmp, buf);
                try { File.Replace(tmp, t.FullPath, null, true); }
                catch
                {
                    File.Copy(tmp, t.FullPath, true);
                    File.Delete(tmp);
                }
                PEInfo pe2 = new PEInfo(t.FullPath);
                byte[] vbuf = File.ReadAllBytes(t.FullPath);
                bool good = true;
                foreach (PatchDef p in applied)
                {
                    uint off = pe2.RvaToOffset(p.Rva);
                    if (off == 0xFFFFFFFF || !PEInfo.StartsWith(vbuf, (int)off, p.Patch)) { good = false; break; }
                }
                if (good)
                {
                    Console.WriteLine("[完成] " + t.RelativePath);
                    ok++;
                }
                else
                {
                    Console.WriteLine("[失败] 写入后校验未通过: " + t.RelativePath);
                    fail++;
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine("[失败] 写入 " + t.RelativePath + ": " + ex.Message);
                fail++;
            }
        }
        Console.WriteLine("补丁完成: 成功 " + ok + " 个文件，失败 " + fail + " 个文件。");
        return fail;
    }

    static int Restore(List<TargetFile> targets)
    {
        StopMuMu();
        int ok = 0, fail = 0;
        foreach (TargetFile t in targets)
        {
            string bp = t.FullPath + ".bak";
            if (!File.Exists(bp))
            {
                Console.WriteLine("[跳过] 无备份: " + t.RelativePath);
                fail++;
                continue;
            }
            try
            {
                File.Copy(bp, t.FullPath, true);
                Console.WriteLine("[恢复] " + t.RelativePath);
                ok++;
            }
            catch (Exception ex)
            {
                Console.WriteLine("[失败] 恢复 " + t.RelativePath + ": " + ex.Message);
                fail++;
            }
        }
        Console.WriteLine("恢复完成: 成功 " + ok + "，失败 " + fail);
        Pause();
        return fail == 0 ? 0 : 1;
    }

    static bool Has(string[] args, string name)
    {
        foreach (string a in args)
            if (string.Equals(a, name, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    static string GetArg(string[] args, string name)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
        return null;
    }

    static void Pause()
    {
        Console.WriteLine("按 Enter 退出...");
        Console.ReadLine();
    }

    static bool IsAdmin()
    {
        try
        {
            WindowsIdentity id = WindowsIdentity.GetCurrent();
            WindowsPrincipal p = new WindowsPrincipal(id);
            return p.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    static string FindInstallDir()
    {
        string[] candidates = new string[]
        {
            DefaultInstall,
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Netease\MuMu Player 12"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Netease\MuMu Player 12")
        };
        foreach (string c in candidates)
            if (File.Exists(Path.Combine(c, @"nx_main\MuMuNxMain.exe"))) return c;

        try
        {
            string baseDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Netease");
            if (Directory.Exists(baseDir))
            {
                foreach (string d in Directory.GetDirectories(baseDir))
                    if (File.Exists(Path.Combine(d, @"nx_main\MuMuNxMain.exe"))) return d;
            }
        }
        catch { }
        return null;
    }

    static void AddTarget(List<TargetFile> list, string installDir, string rel, bool critical, params PatchDef[] patches)
    {
        TargetFile t = new TargetFile();
        t.FullPath = Path.Combine(installDir, rel);
        t.RelativePath = rel;
        t.Critical = critical;
        t.Patches.AddRange(patches);
        list.Add(t);
    }

    static List<TargetFile> BuildTargets(string installDir)
    {
        List<TargetFile> list = new List<TargetFile>();

        AddTarget(list, installDir, @"nx_main\MuMuNxMain.exe", true,
            new PatchDef("MuMuNxMain startStartupImage", 0xF4F7C0, "C3", "48895C241048896C"),
            new PatchDef("MuMuNxMain fetchImageInfos_", 0x11BD480, "31C0C3", "488BC44889581048"),
            new PatchDef("MuMuNxMain downloadImages_", 0x11BA3C0, "31C0C3", "48895C2410555657"),
            new PatchDef("MuMuNxMain sendEventCacheStartupImage_", 0x11C2390, "31C0C3", "48895C241048896C"),
            new PatchDef("MuMuNxMain sendEventStartupImageUpdate_", 0x11C2640, "31C0C3", "48895C241048896C"),
            new PatchDef("MuMuNxMain membershipExpirationPopup", 0x147E90, "31C0C3", "48895C240848896C"),
            new PatchDef("MuMuNxMain member_remove_ad_ok", 0x144420, "31C0C3", "48895C2418488974"));

        AddTarget(list, installDir, @"nx_main\MuMuNxService.exe", true,
            new PatchDef("MuMuNxService handleAdsDisplay_", 0x6D1D0, "C3", "48895C2410488974"),
            new PatchDef("MuMuNxService showWin", 0x88450, "31C0C3", "48895C2418488974"),
            new PatchDef("MuMuNxService handleUpdateData", 0x7C3D0, "C3", "48895C2418488974"),
            new PatchDef("MuMuNxService fetchInstalledAppsMessage", 0x67100, "31C0C3", "488BC44889581048"),
            new PatchDef("MuMuNxService fetchUuidMessage", 0x678F0, "31C0C3", "4055535657415441"),
            new PatchDef("MuMuNxService fetchBootAppsMessage", 0x67DF0, "31C0C3", "4055535657415441"),
            new PatchDef("MuMuNxService messageCallback", 0x680B0, "31C0C3", "84D20F8444040000"),
            new PatchDef("MuMuNxService fetchBootAppsMessage2", 0x68610, "31C0C3", "488BC44889581048"),
            new PatchDef("MuMuNxService fetchInstalledAppsMessage2", 0x68E00, "31C0C3", "4055535657415441"),
            new PatchDef("MuMuNxService ServicePresenter fetchMessage", 0x109B20, "31C0C3", "48895C2410488974"),
            new PatchDef("MuMuNxService ServicePresenter fetchAppMessage", 0x109650, "31C0C3", "48895C2410488974"),
            new PatchDef("MuMuNxService ServicePresenter fetchInstalledAppsMessage", 0x109980, "31C0C3", "48895C2410488974"),
            new PatchDef("MuMuNxService ServicePresenter fetchBootAppsMessage", 0x1097E0, "31C0C3", "48895C2410488974"),
            new PatchDef("MuMuNxService ServicePresenter fetchUuidMessage", 0x109CE0, "31C0C3", "488BC44889581848"),
            new PatchDef("MuMuNxService ServicePresenter handleMessage", 0x10CAE0, "31C0C3", "48895C2418488974"),
            new PatchDef("MuMuNxService processLaunchEventNotification_", 0x6FC30, "31C0C3", "48895C2418555657"),
            new PatchDef("MuMuNxService RemoveCampaignFeatureGrayRequester request", 0x9737C0, "31C0C3", "405356574883EC40"),
            new PatchDef("MuMuNxService RemoveCampaignFeatureGrayRequester handleResponse", 0x973920, "31C0C3", "4055535657415441"),
            new PatchDef("MuMuNxService getMembershipPurchaseLink", 0x6C1BA0, "31C0C3", "48895C2420555657"),
            new PatchDef("MuMuNxService enableMemberTrail", 0x6CCF40, "31C0C3", "4053565741544155"));

        AddTarget(list, installDir, @"nx_main\MuMuNxLauncher.exe", false,
            new PatchDef("MuMuNxLauncher startStartupImage", 0x47A9B0, "C3", "48895C241048896C"));

        string devRoot = Path.Combine(installDir, "nx_device");
        bool foundDevice = false;
        if (Directory.Exists(devRoot))
        {
            List<string> dirs = new List<string>(Directory.GetDirectories(devRoot));
            dirs.Sort(delegate(string a, string b)
            {
                Version va, vb;
                bool oka = Version.TryParse(Path.GetFileName(a), out va);
                bool okb = Version.TryParse(Path.GetFileName(b), out vb);
                if (oka && okb) return vb.CompareTo(va);
                return string.Compare(b, a, StringComparison.OrdinalIgnoreCase);
            });
            foreach (string d in dirs)
            {
                string exe = Path.Combine(d, @"shell\MuMuNxDevice.exe");
                if (!File.Exists(exe)) continue;
                AddTarget(list, installDir, exe.Substring(installDir.Length).TrimStart('\\'), true,
                    new PatchDef("MuMuNxDevice startStartupImage", 0x119E2C0, "C3", "48895C241048896C"),
                    new PatchDef("MuMuNxDevice fetchImageInfos_", 0x10322F0, "31C0C3", "488BC44889581048"),
                    new PatchDef("MuMuNxDevice notifyStartupImageButtonClicked", 0x117E050, "31C0C3", "48895C2418555657"),
                    new PatchDef("MuMuNxDevice ShowLaunchingCampaign", 0x1193A40, "31C0C3", "488954241048894C"));
                foundDevice = true;
                break;
            }
        }
        if (!foundDevice) Console.WriteLine("[警告] 未找到 nx_device\\*\\shell\\MuMuNxDevice.exe");
        return list;
    }

    static void StopMuMu()
    {
        Console.WriteLine("正在关闭 MuMu 进程...");
        string mgr = Path.Combine(DefaultInstall, @"nx_main\MuMuManager.exe");
        if (File.Exists(mgr))
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(mgr, "main close");
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                using (Process p = Process.Start(psi))
                    if (p != null) p.WaitForExit(5000);
            }
            catch { }
        }
        Thread.Sleep(1500);
        string[] names = new string[] { "MuMuNxMain", "MuMuNxService", "MuMuNxLauncher", "MuMuNxDevice", "MuMuNxSVC", "CefViewWing", "MuMuManager" };
        foreach (string n in names)
        {
            foreach (Process p in Process.GetProcessesByName(n))
            {
                try
                {
                    p.Kill();
                    p.WaitForExit(5000);
                    Console.WriteLine("  已结束 " + n + " (PID " + p.Id + ")");
                }
                catch (Exception ex)
                {
                    Console.WriteLine("  无法结束 " + n + " (PID " + p.Id + "): " + ex.Message);
                }
            }
        }
        Thread.Sleep(1000);
    }

    static void CleanCaches()
    {
        string data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Netease", "MuMuPlayer", "data");
        foreach (string n in new string[] { "startupImage", "ProgramAds" })
        {
            string dir = Path.Combine(data, n);
            try
            {
                if (!Directory.Exists(dir)) continue;
                Directory.Delete(dir, true);
                Console.WriteLine("[缓存] 已删除 " + dir);
            }
            catch (Exception ex)
            {
                Console.WriteLine("[警告] 清理缓存失败 " + dir + ": " + ex.Message);
            }
        }
    }
}
