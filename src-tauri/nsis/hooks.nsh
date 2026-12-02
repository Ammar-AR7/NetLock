!macro NSIS_HOOK_PREINSTALL
  nsExec::ExecToLog 'taskkill /F /IM netlock.exe /T'
  Pop $0
  nsExec::ExecToLog 'sc.exe stop NetLockService'
  Pop $0
  Sleep 1400
  nsExec::ExecToLog 'taskkill /F /IM netlock-service.exe /T'
  Pop $0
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
  Sleep 500
  nsExec::ExecToLog 'taskkill /F /IM netlock-service.exe /T'
  Pop $0
!macroend
