#Requires -RunAsAdministrator
<#
  Faz 2 - Windows Guvenlik Duvari (WFP) paket dusurme kaydini ACAR.
  Olay 5152 = guvenlik duvarinin engelleyip dusurdugu paket.
  Port taramasi gibi saldirilar bu olaylarla gorunur hale gelir.
  NOT: Cok log uretebilir. Tespit testinden sonra faz2-wfp-kapat.ps1 ile kapat.
  Calistirma (VM icinde, YONETICI PowerShell):
    Set-ExecutionPolicy -Scope Process Bypass -Force; & \\VBoxSvr\socscripts\faz2-wfp-ac.ps1
#>
$ErrorActionPreference = 'Stop'
Write-Host "WFP paket dusurme denetimi aciliyor..." -ForegroundColor Cyan
# Filtering Platform Packet Drop (GUID, dil bagimsiz)
auditpol /set /subcategory:"{0CCE9225-69AE-11D9-BED3-505054503030}" /failure:enable | Out-Null
$s = auditpol /get /subcategory:"{0CCE9225-69AE-11D9-BED3-505054503030}"
$s | Select-String 'Filtering|Packet'
Write-Host "[OK] Artik engellenen paketler Security log'una 5152 olarak yazilacak." -ForegroundColor Green
Write-Host "Saldirgan makineden taramayi tekrar yapinca Splunk'ta gorunecek."
