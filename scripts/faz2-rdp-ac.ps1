#Requires -RunAsAdministrator
# Faz 2 - RDP'yi (3389) ACAR ve firewall'da izin verir.
# Amac: brute force (T1110) icin gercekci bir saldiri yuzeyi yaratmak.
# Dil bagimsizligi icin firewall grubu GUID/kaynak adiyla acilir (DisplayGroup Turkce Windows'ta degisir).
# Calistirma: Set-ExecutionPolicy -Scope Process Bypass -Force; & \\VBoxSvr\socscripts\faz2-rdp-ac.ps1

Write-Host "== RDP aciliyor ==" -ForegroundColor Cyan

# 1) RDP baglantilarina izin ver (registry)
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 0
Write-Host "[OK] fDenyTSConnections = 0 (RDP baglantilari acik)"

# 2) RDP servisini baslat ve otomatik yap
Set-Service -Name TermService -StartupType Automatic -ErrorAction SilentlyContinue
Start-Service -Name TermService -ErrorAction SilentlyContinue
Write-Host "[OK] TermService calisiyor"

# 3) Firewall: Remote Desktop grubunu ac (dil bagimsiz grup adi)
Enable-NetFirewallRule -Group "@FirewallAPI.dll,-28752" -ErrorAction SilentlyContinue
# Guvenlik agi: ismi ne olursa olsun 3389/TCP gelen kuralini da ekle
if (-not (Get-NetFirewallRule -DisplayName "SOC-Lab RDP 3389" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "SOC-Lab RDP 3389" -Direction Inbound -Protocol TCP -LocalPort 3389 -Action Allow | Out-Null
}
Write-Host "[OK] Firewall 3389/TCP gelen trafige izin veriyor"

Write-Host ""
Write-Host "[HAZIR] RDP artik 192.168.56.102:3389 uzerinden erisilebilir." -ForegroundColor Green
Write-Host "        Test bitince faz2-rdp-kapat.ps1 ile geri kapat." -ForegroundColor Yellow
