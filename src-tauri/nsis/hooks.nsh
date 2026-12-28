!macro NSIS_HOOK_PREINSTALL
  ; Cleanly stop NetLock UI, Windows Service, and WinDivert kernel driver before replacing binaries.
  ; Avoid /T on netlock.exe so the installer itself can never be caught in a process-tree kill.
  DetailPrint "Stopping running NetLock application..."
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM netlock.exe'
  Pop $0
  Sleep 500
  DetailPrint "Stopping NetLockService..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop NetLockService'
  Pop $0
  Sleep 1500
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM netlock-service.exe /T'
  Pop $0
  DetailPrint "Releasing WinDivert driver handles..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop WinDivert'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop WinDivert1.4'
  Pop $0
  Sleep 1000
!macroend

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Installing and starting NetLockService..."
  nsExec::ExecToLog '"$INSTDIR\resources\netlock-service.exe" --install --start'
  Pop $0
  ${If} $0 != 0
    DetailPrint "WARNING: netlock-service.exe --install --start exited with code $0"
    ${IfNot} ${Silent}
      ${If} $LANGUAGE = 1025
        MessageBox MB_ICONEXCLAMATION|MB_OK "تعذّر تثبيت أو تشغيل خدمة NetLockService تلقائياً (الرمز: $0). يمكنك إعادة المحاولة من داخل التطبيق."
      ${Else}
        MessageBox MB_ICONEXCLAMATION|MB_OK "NetLockService could not be installed or started automatically (exit code: $0). You can retry from inside the NetLock dashboard."
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM netlock.exe /T'
  Pop $0

  ${If} $UpdateMode = 1
    ; In-place upgrade: only stop services gently so rules, database, and service registration stay intact.
    DetailPrint "Upgrade mode detected; stopping services without removing NetLockService..."
    nsExec::ExecToLog '"$SYSDIR\sc.exe" stop NetLockService'
    Pop $0
    Sleep 800
    nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM netlock-service.exe /T'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\sc.exe" stop WinDivert'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\sc.exe" stop WinDivert1.4'
    Pop $0
    Sleep 700
  ${Else}
    ; Full uninstall: restore WFP/Windows Update state, uninstall NetLockService, and clean up WinDivert drivers.
    StrCpy $1 1
    ${If} ${FileExists} "$INSTDIR\resources\netlock-service.exe"
      nsExec::ExecToLog '"$INSTDIR\resources\netlock-service.exe" --uninstall'
      Pop $1
      ${If} $1 != 0
        DetailPrint "WARNING: netlock-service.exe --uninstall exited with code $1; running sc.exe fallback cleanup."
      ${EndIf}
    ${Else}
      DetailPrint "netlock-service.exe not found; running sc.exe fallback cleanup."
    ${EndIf}

    nsExec::ExecToLog '"$SYSDIR\sc.exe" stop NetLockService'
    Pop $0
    Sleep 800
    nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM netlock-service.exe /T'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\sc.exe" delete NetLockService'
    Pop $0

    nsExec::ExecToLog '"$SYSDIR\sc.exe" stop WinDivert'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\sc.exe" delete WinDivert'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\sc.exe" stop WinDivert1.4'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\sc.exe" delete WinDivert1.4'
    Pop $0
    Sleep 700
  ${EndIf}
!macroend
