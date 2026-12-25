; Idempotent Windows Defender Firewall hooks for FastTransfer NSIS Installer
; Safe for in-place upgrades (no duplicate rules)

!macro NSIS_HOOK_PREINSTALL
  ; Clean up old v0.2.0 binary name during in-place upgrade to FastTransfer.exe
  IfFileExists "$INSTDIR\fast-transfer.exe" 0 +2
    Delete "$INSTDIR\fast-transfer.exe"
!macroend

!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FastTransfer" program="$INSTDIR\${MAINBINARYNAME}.exe"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FastTransfer" program="$INSTDIR\fast-transfer.exe"'
  Pop $0
  IfFileExists "$INSTDIR\${MAINBINARYNAME}.exe" 0 +9
    nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall add rule name="FastTransfer" dir=in action=allow program="$INSTDIR\${MAINBINARYNAME}.exe" enable=yes profile=domain,private protocol=TCP remoteip=localsubnet'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall add rule name="FastTransfer" dir=in action=allow program="$INSTDIR\${MAINBINARYNAME}.exe" enable=yes profile=domain,private protocol=UDP localport=45888 remoteip=localsubnet'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall add rule name="FastTransfer" dir=in action=allow program="$INSTDIR\${MAINBINARYNAME}.exe" enable=yes profile=domain,private protocol=UDP localport=5353 remoteip=localsubnet'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall add rule name="FastTransfer" dir=out action=allow program="$INSTDIR\${MAINBINARYNAME}.exe" enable=yes profile=domain,private remoteip=localsubnet'
    Pop $0
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="FastTransfer" program="$INSTDIR\${MAINBINARYNAME}.exe"'
  Pop $0
!macroend
