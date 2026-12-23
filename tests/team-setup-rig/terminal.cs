// A terminal for the Windows rig (pwsh-rig.ps1): a pseudo console, as Windows Terminal and VS Code make one
// for each tab, so a program in it has a real console. And the time since the last key or mouse move.
using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public class RigTerminal : IDisposable {
  [StructLayout(LayoutKind.Sequential)] struct COORD { public short X; public short Y; }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct STARTUPINFO {
    public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
    public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
  }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }
  [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }
  [DllImport("kernel32.dll")] static extern int CreatePseudoConsole(COORD size, SafeFileHandle i, SafeFileHandle o, uint flags, out IntPtr h);
  [DllImport("kernel32.dll")] static extern void ClosePseudoConsole(IntPtr h);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool CreatePipe(out SafeFileHandle r, out SafeFileHandle w, IntPtr sa, int size);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr l, int n, int f, ref IntPtr size);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr l, uint f, IntPtr a, IntPtr v, IntPtr s, IntPtr p, IntPtr r);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string dir, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
  [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
  IntPtr hpc; PROCESS_INFORMATION pi; FileStream reader, writer; StringBuilder text = new StringBuilder(); Thread pump;
  public int Pid { get { return pi.dwProcessId; } }
  public RigTerminal(string command, string dir) {
    SafeFileHandle inR, inW, outR, outW;
    CreatePipe(out inR, out inW, IntPtr.Zero, 0); CreatePipe(out outR, out outW, IntPtr.Zero, 0);
    COORD size; size.X = 500; size.Y = 50;   // no line of ours wraps
    int hr = CreatePseudoConsole(size, inR, outW, 0, out hpc);
    if (hr != 0) throw new Exception("CreatePseudoConsole " + hr);
    IntPtr need = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref need);
    STARTUPINFOEX si = new STARTUPINFOEX(); si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
    si.StartupInfo.dwFlags = 0x100; // STARTF_USESTDHANDLES with none: the child must not get the rig's own redirected ones
    si.lpAttributeList = Marshal.AllocHGlobal(need);
    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, ref need)) throw new Exception("InitializeProcThreadAttributeList");
    if (!UpdateProcThreadAttribute(si.lpAttributeList, 0, (IntPtr)0x20016, hpc, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) throw new Exception("UpdateProcThreadAttribute");
    if (!CreateProcessW(null, new StringBuilder(command), IntPtr.Zero, IntPtr.Zero, false, 0x80000, IntPtr.Zero, dir, ref si, out pi)) throw new Exception("CreateProcess " + Marshal.GetLastWin32Error());
    inR.Dispose(); outW.Dispose();
    reader = new FileStream(outR, FileAccess.Read); writer = new FileStream(inW, FileAccess.Write);
    pump = new Thread(delegate() { byte[] b = new byte[4096]; int n; try { while ((n = reader.Read(b, 0, b.Length)) > 0) lock (text) text.Append(Encoding.UTF8.GetString(b, 0, n)); } catch { } });
    pump.IsBackground = true; pump.Start();
  }
  public string Text { get { lock (text) return text.ToString(); } }
  public void Type(string s) { byte[] b = Encoding.UTF8.GetBytes(s); writer.Write(b, 0, b.Length); writer.Flush(); }
  public bool WaitExit(int ms) { return WaitForSingleObject(pi.hProcess, (uint)ms) == 0; }
  public int ExitCode { get { uint c; GetExitCodeProcess(pi.hProcess, out c); return (int)c; } }
  public void Dispose() { ClosePseudoConsole(hpc); pump.Join(120000); writer.Dispose(); reader.Dispose(); }
}

public static class RigInput {
  [StructLayout(LayoutKind.Sequential)] struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }
  [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LASTINPUTINFO i);
  [DllImport("user32.dll")] static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
  public static double SecondsSince() {
    LASTINPUTINFO i = new LASTINPUTINFO(); i.cbSize = 8;
    if (!GetLastInputInfo(ref i)) throw new Exception("GetLastInputInfo");
    return unchecked((uint)Environment.TickCount - i.dwTime) / 1000.0;
  }
  // The key F15, which no program uses.
  public static void Key() { keybd_event(0x7E, 0, 0, UIntPtr.Zero); keybd_event(0x7E, 0, 2, UIntPtr.Zero); }
}
