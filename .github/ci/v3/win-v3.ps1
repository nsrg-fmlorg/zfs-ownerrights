# win-v3.ps1: the Windows Client for NFS against an NFSv3 server, as the
# members m1 (2001), m2 (2002) and out (2003) of proj (3000).  The server
# side made the areas and the files before this runs; this only acts, and
# the server side counts the ACLs afterwards.  Output goes to $Log.
param($Server, $Export, $Log)
$ErrorActionPreference = 'Continue'
Start-Transcript -Path $Log -Force | Out-Null
# The runner writes go.txt to the shared folder when the server is up.
for ($i = 0; $i -lt 360 -and -not (Test-Path \\host.lan\Data\go.txt); $i++) { Start-Sleep 10 }
"go.txt after $($i * 10)s: $(Test-Path \\host.lan\Data\go.txt)"
Get-Date -Format o
whoami
cmd /c ver
$Share = "\\$Server\" + ($Export.Trim('/') -replace '/', '\')
"share $Share"
Install-WindowsFeature NFS-Client 2>&1 | Out-String
Get-WindowsFeature NFS-Client | Out-String

# Identity mapping by file (Client for NFS reads these when there is no AD).
# With proj only in the group file m2 got none of proj's rights on the
# server (run 48609070415), so the members have proj as their primary
# group here.
$etc = "$env:windir\System32\drivers\etc"
Set-Content "$etc\passwd" -Encoding ascii -Value @(
    "m1:x:2001:3000:m1:/home/m1:",
    "m2:x:2002:3000:m2:/home/m2:",
    "out:x:2003:2000:out:/home/out:")
Set-Content "$etc\group" -Encoding ascii -Value @(
    "orusers:x:2000:m1,m2,out",
    "proj:x:3000:m1,m2",
    "solo:x:3001:m1")
# UDP through QEMU's user network gets no answer, and a server that lists
# NFS over UDP first in rpcbind (NetBSD's nfsd(8)) was not mounted.
nfsadmin client config protocol=TCP 2>&1 | Out-String
nfsadmin client stop 2>&1 | Out-String
nfsadmin client start 2>&1 | Out-String
nfsadmin client 2>&1 | Out-String

$chars = (48..57) + (65..90) + (97..122)
$plain = (-join ($chars | Get-Random -Count 24 | ForEach-Object { [char]$_ })) + 'aB3!'
$sec = ConvertTo-SecureString $plain -AsPlainText -Force
foreach ($u in 'm1', 'm2', 'out') {
    New-LocalUser -Name $u -Password $sec -PasswordNeverExpires | Out-Null
    Add-LocalGroupMember -Group Users -Member $u
}
New-Item -ItemType Directory -Force C:\w3 | Out-Null
icacls C:\w3 /grant '*S-1-5-32-545:(OI)(CI)F' | Out-Null
$script:n = 0
function RunAs($user, $cmd) {
    $script:n++
    $bat = "C:\w3\t$($script:n).cmd"
    $out = "C:\w3\t$($script:n).txt"
    Set-Content -Path $bat -Encoding ascii -Value "@echo off`r`n($cmd) > `"$out`" 2>&1`r`necho rc=%ERRORLEVEL% >> `"$out`""
    $cred = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$user", $sec)
    # A command that does not come back in 180 s is killed and said so, so
    # one hung NFS call does not take the rest of the run with it.  Every
    # result also goes to the shared folder at once.
    $r = @("=== [$user] $cmd")
    try {
        $p = Start-Process -FilePath cmd.exe -ArgumentList '/c', $bat -Credential $cred `
            -WorkingDirectory 'C:\w3' -LoadUserProfile -WindowStyle Hidden -PassThru
        if (-not $p.WaitForExit(180000)) {
            $r += "HUNG after 180s, killed"
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            Get-Process cmd, powershell -IncludeUserName -ErrorAction SilentlyContinue |
                Where-Object { $_.UserName -like "*\$user" } | Stop-Process -Force -ErrorAction SilentlyContinue
        }
    } catch { $r += "START FAILED: $_" }
    if (Test-Path $out) { $r += Get-Content $out } else { $r += '(no output file)' }
    Add-Content -Path \\host.lan\Data\win-v3-progress.log -Value $r -ErrorAction SilentlyContinue
    $r
}

"##### the server as Windows reaches it"
foreach ($p in 111, 2049, 4046) { "tcp $p " + (Test-NetConnection $Server -Port $p -WarningAction SilentlyContinue).TcpTestSucceeded }
rpcinfo -p $Server 2>&1 | Out-String
showmount -e $Server 2>&1 | Out-String
"##### how each member is seen"
foreach ($u in 'm1', 'm2', 'out') {
    RunAs $u "mount -o mtype=hard $Share X: & mount & net use X: /delete /y"
}
function Act($d, $name, $user, $cmd) {
    $f = "$d\$name"
    RunAs m1 "echo a>$f"
    RunAs $user $cmd.Replace('@F@', $f)
    RunAs m1 "powershell -NoProfile -ExecutionPolicy Bypass -File C:\OEM\nfsattr.ps1 $f"
}
foreach ($a in 'v3or-win', 'v3st-win') {
    $d = "$Share\$a"
    "##### $a"
    RunAs m1 "dir $d"
    RunAs m1 "icacls $d"
    # Client for NFS has no chmod; what changes the mode from Windows is the
    # security descriptor it shows for the mode (icacls, Set-Acl) and the
    # read-only attribute.
    Act $d 'icacls-m1-grant' m1 'icacls @F@ /grant Everyone:F'
    Act $d 'icacls-m1-deny' m1 'icacls @F@ /deny Everyone:W'
    Act $d 'icacls-m1-reset' m1 'icacls @F@ /reset'
    Act $d 'icacls-m1-inh' m1 'icacls @F@ /inheritance:r'
    Act $d 'icacls-m2-grant' m2 'icacls @F@ /grant Everyone:F'
    Act $d 'icacls-out-grant' out 'icacls @F@ /grant Everyone:F'
    Act $d 'setacl-m1' m1 'powershell -NoProfile -Command "$a=Get-Acl @F@; $a.SetAccessRuleProtection($true,$false); Set-Acl @F@ $a"'
    # chmod and chown as Cygwin does them on NFS: the NfsV3Attributes EA.
    $na = 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\OEM\nfsattr.ps1 @F@'
    Act $d 'chmod-m1-600' m1 "$na mode=600"
    Act $d 'chmod-m1-660' m1 "$na mode=660"
    Act $d 'chmod-m1-777' m1 "$na mode=777"
    Act $d 'chmod-m2-666' m2 "$na mode=666"
    Act $d 'chmod-out-666' out "$na mode=666"
    Act $d 'chgrp-m1-solo' m1 "$na gid=3001"
    Act $d 'chown-m1-m2' m1 "$na uid=2002"
    Act $d 'ro-m1' m1 'powershell -NoProfile -Command "(Get-Item @F@).IsReadOnly = $true"'
    Act $d 'ro-m2' m2 'powershell -NoProfile -Command "(Get-Item @F@).IsReadOnly = $true"'
    Act $d 'setowner-m1-m2' m1 'icacls @F@ /setowner m2'
    Act $d 'utime-m1' m1 'powershell -NoProfile -Command "(Get-Item @F@).LastWriteTime = ''2020-01-01''"'
    Act $d 'utime-m2' m2 'powershell -NoProfile -Command "(Get-Item @F@).LastWriteTime = ''2020-01-01''"'
    Act $d 'utime-out' out 'powershell -NoProfile -Command "(Get-Item @F@).LastWriteTime = ''2020-01-01''"'
    Act $d 'trunc-m1' m1 'powershell -NoProfile -Command "$s=[IO.File]::Open(''@F@'',''Open'',''ReadWrite''); $s.SetLength(0); $s.Close()"'
    Act $d 'trunc-m2' m2 'powershell -NoProfile -Command "$s=[IO.File]::Open(''@F@'',''Open'',''ReadWrite''); $s.SetLength(0); $s.Close()"'
    Act $d 'trunc-out' out 'powershell -NoProfile -Command "$s=[IO.File]::Open(''@F@'',''Open'',''ReadWrite''); $s.SetLength(0); $s.Close()"'
    "--- reading and writing"
    RunAs m1 "echo a>$d\rw"
    foreach ($u in 'm1', 'm2', 'out') {
        RunAs $u "powershell -NoProfile -Command `"[IO.File]::ReadAllText('$d\rw')`""
        RunAs $u "echo $u>>$d\rw"
    }
    "--- creating"
    RunAs m1 "echo n>$d\new-m1"
    RunAs m1 "mkdir $d\dir-m1"
    RunAs m2 "echo s>$d\dir-m1\sub"
    RunAs m1 "powershell -NoProfile -Command `"`$s=[IO.File]::Open('$d\excl-m1','CreateNew','ReadWrite'); `$s.Close()`""
    RunAs m1 "powershell -NoProfile -Command `"`$s=[IO.File]::Open('$d\excl-m1','CreateNew','ReadWrite'); `$s.Close()`""
    RunAs out "echo n>$d\new-out"
    foreach ($x in 'new-m1', 'dir-m1', 'dir-m1\sub', 'excl-m1', 'new-out') { RunAs m1 "powershell -NoProfile -ExecutionPolicy Bypass -File C:\OEM\nfsattr.ps1 $d\$x" }
    RunAs m1 "powershell -NoProfile -ExecutionPolicy Bypass -File C:\OEM\nfsattr.ps1 $d\new-m1 mode=600"
}
Get-Date -Format o
"WINV3-DONE"
Stop-Transcript | Out-Null
