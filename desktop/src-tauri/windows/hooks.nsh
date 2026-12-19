; NetworkTools installer hooks (Tauri NSIS).
; The installer already asks to close NetworkTools.exe. The engine is a separate process
; (networktools-engine.exe); if the app ever crashed and left it running, it would hold its files open,
; so stop that one leftover process before files are replaced or removed. Nothing else is touched.

!macro NSIS_HOOK_PREINSTALL
  nsExec::Exec 'taskkill /F /IM networktools-engine.exe'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::Exec 'taskkill /F /IM networktools-engine.exe'
!macroend
