!macro NSIS_HOOK_PREINSTALL
  ; Cleanly stop NetLock UI, Windows Service, and WinDivert kernel driver before replacing binaries
  DetailPrint "Stopping running NetLock application..."
  nsExec::ExecToLog 'taskkill /F /IM netlock.exe /T'
  Pop $0
  DetailPrint "Stopping NetLockService..."
  nsExec::ExecToLog 'sc.exe stop NetLockService'
  Pop $0
  Sleep 1200
  nsExec::ExecToLog 'taskkill /F /IM netlock-service.exe /T'
  Pop $0
  DetailPrint "Releasing WinDivert driver handles..."
  nsExec::ExecToLog 'sc.exe stop WinDivert'
  Pop $0
  nsExec::ExecToLog 'sc.exe stop WinDivert1.4'
  Pop $0
  Sleep 800
!macroend

!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog '"$INSTDIR\resources\netlock-service.exe" --install --start'
  Pop $0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog 'taskkill /F /IM netlock.exe /T'
  Pop $0
  nsExec::ExecToLog '"$INSTDIR\resources\netlock-service.exe" --uninstall'
  Pop $0
  nsExec::ExecToLog 'sc.exe stop NetLockService'
  Pop $0
  Sleep 800
  nsExec::ExecToLog 'taskkill /F /IM netlock-service.exe /T'
  Pop $0
  nsExec::ExecToLog 'sc.exe stop WinDivert'
  Pop $0
  nsExec::ExecToLog 'sc.exe stop WinDivert1.4'
  Pop $0
  Sleep 700
!macroend
