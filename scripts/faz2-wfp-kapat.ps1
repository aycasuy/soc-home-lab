#Requires -RunAsAdministrator
# Faz 2 - WFP paket dusurme kaydini KAPATIR (gurultuyu durdurur).
# Calistirma: Set-ExecutionPolicy -Scope Process Bypass -Force; & \\VBoxSvr\socscripts\faz2-wfp-kapat.ps1
auditpol /set /subcategory:"{0CCE9225-69AE-11D9-BED3-505054503030}" /failure:disable | Out-Null
Write-Host "[OK] WFP paket dusurme denetimi kapatildi (5152 artik uretilmeyecek)." -ForegroundColor Green
