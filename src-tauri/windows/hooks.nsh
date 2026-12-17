; Idempotent Windows Defender Firewall hooks for FastTransfer NSIS Installer
; Safe for in-place upgrades (no duplicate rules)

!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="FastTransfer"'
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="FastTransfer" dir=in action=allow program="$INSTDIR\FastTransfer.exe" enable=yes profile=private,public'
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="FastTransfer" dir=out action=allow program="$INSTDIR\FastTransfer.exe" enable=yes profile=private,public'
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="FastTransfer"'
!macroend
