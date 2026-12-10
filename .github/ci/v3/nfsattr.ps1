# nfsattr.ps1 PATH [mode=OCTAL] [uid=N] [gid=N]: read, and change, the NFS
# attributes Client for NFS keeps in the extended attribute
# "NfsV3Attributes" (an fattr3, the layout Cygwin uses for its chmod and
# chown on NFS).  Prints type, mode, uid, gid as read before and after.
param($Path, [string[]]$Set = @())
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class NfsEa {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint c, uint f, IntPtr t);
    [DllImport("ntdll.dll")]
    static extern int NtQueryEaFile(SafeFileHandle h, byte[] io, byte[] buf, uint len, bool single, byte[] list, uint listlen, IntPtr idx, bool restart);
    [DllImport("ntdll.dll")]
    static extern int NtSetEaFile(SafeFileHandle h, byte[] io, byte[] buf, uint len);
    const string Name = "NfsV3Attributes";
    static SafeFileHandle Open(string p, bool w) {
        uint acc = 0x80 | 0x8 | (w ? 0x10u | 0x100u : 0u);  // READ_ATTRIBUTES|READ_EA (+WRITE_EA|WRITE_ATTRIBUTES)
        var h = CreateFileW(p, acc, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
        if (h.IsInvalid) throw new Exception("open " + p + ": " + Marshal.GetLastWin32Error());
        return h;
    }
    public static byte[] Get(string p) {
        using (var h = Open(p, false)) {
            var buf = new byte[512]; var io = new byte[16];
            // Client for NFS answers only an EA asked for by name.
            var list = new byte[4 + 1 + Name.Length + 1 + 2];
            list[4] = (byte)Name.Length;
            System.Text.Encoding.ASCII.GetBytes(Name).CopyTo(list, 5);
            int st = NtQueryEaFile(h, io, buf, (uint)buf.Length, true, list, (uint)list.Length, IntPtr.Zero, true);
            if (st != 0) throw new Exception("NtQueryEaFile 0x" + st.ToString("x"));
            int off = 0;
            while (true) {
                int next = BitConverter.ToInt32(buf, off);
                int nl = buf[off + 5]; int vl = BitConverter.ToUInt16(buf, off + 6);
                string n = System.Text.Encoding.ASCII.GetString(buf, off + 8, nl);
                if (n == Name) { var v = new byte[vl]; Array.Copy(buf, off + 8 + nl + 1, v, 0, vl); return v; }
                if (next == 0) break; off += next;
            }
            throw new Exception("no " + Name);
        }
    }
    public static int Set(string p, byte[] v) {
        var buf = new byte[8 + Name.Length + 1 + v.Length + 4];
        buf[5] = (byte)Name.Length;
        BitConverter.GetBytes((ushort)v.Length).CopyTo(buf, 6);
        System.Text.Encoding.ASCII.GetBytes(Name).CopyTo(buf, 8);
        v.CopyTo(buf, 8 + Name.Length + 1);
        using (var h = Open(p, true)) { return NtSetEaFile(h, new byte[16], buf, (uint)buf.Length); }
    }
}
'@
function Show($v) {
    "len=$($v.Length) type=$([BitConverter]::ToUInt32($v,0)) mode=$([Convert]::ToString([BitConverter]::ToUInt32($v,4),8)) uid=$([BitConverter]::ToUInt32($v,12)) gid=$([BitConverter]::ToUInt32($v,16))"
}
try { $v = [NfsEa]::Get($Path); "before: $(Show $v)" } catch { "get: $_"; exit 2 }
if ($Set.Count -eq 0) { exit 0 }
# As Cygwin does: a zeroed fattr3 with the type and only what changes;
# the whole fattr3 as read back is refused (STATUS_INVALID_PARAMETER).
# A zero mode is taken as mode 0, so a change of owner or group carries
# the mode it had.
$t = [BitConverter]::ToUInt32($v, 0); $m = [BitConverter]::ToUInt32($v, 4)
$v = New-Object byte[] $v.Length
[BitConverter]::GetBytes($t).CopyTo($v, 0)
[BitConverter]::GetBytes($m).CopyTo($v, 4)
foreach ($kv in $Set) {
    $k, $x = $kv -split '='
    switch ($k) {
        'mode' { [BitConverter]::GetBytes([Convert]::ToUInt32($x, 8)).CopyTo($v, 4) }
        'uid'  { [BitConverter]::GetBytes([uint32]$x).CopyTo($v, 12) }
        'gid'  { [BitConverter]::GetBytes([uint32]$x).CopyTo($v, 16) }
    }
}
$st = [NfsEa]::Set($Path, $v)
"NtSetEaFile status=0x$($st.ToString('x'))"
try { "after: $(Show ([NfsEa]::Get($Path)))" } catch { "get after: $_" }
if ($st -ne 0) { exit 1 }
