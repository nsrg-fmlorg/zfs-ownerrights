@echo off
rem Run by dockur/windows at the end of setup.  C:\OEM\target.txt holds
rem the server address and the export, separated by a space.
for /f "usebackq tokens=1,2" %%a in ("C:\OEM\target.txt") do (
  powershell -NoProfile -ExecutionPolicy Bypass -File C:\OEM\win-v3.ps1 %%a %%b C:\OEM\win-v3.log
)
copy /y C:\OEM\win-v3.log \\host.lan\Data\win-v3.log
echo done> \\host.lan\Data\done.txt
