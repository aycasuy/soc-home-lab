#Requires -RunAsAdministrator
# Faz 2 - RDP'yi (3389) tekrar KAPATIR, test sonrasi saldiri yuzeyini kaldirir.
# Calistirma: Set-ExecutionPolicy -Scope Process Bypass -Force; & \\VBoxSvr\socscripts\faz2-rdp-kapat.ps1

Write-Host "== RDP kapatiliyor ==" -ForegroundColor Cyan

# 1) RDP baglantilarini reddet
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 1
Write-Host "[OK] fDenyTSConnections = 1 (RDP baglantilari kapali)"

# 2) Firewall grubunu kapat + bizim ekledigimiz kurali sil
Disable-NetFirewallRule -Group "@FirewallAPI.dll,-28752" -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName "SOC-Lab RDP 3389" -ErrorAction SilentlyContinue
Write-Host "[OK] Firewall 3389/TCP gelen trafigi tekrar engelliyor"

Write-Host ""
Write-Host "[HAZIR] RDP kapatildi, saldiri yuzeyi kaldirildi." -ForegroundColor Green
