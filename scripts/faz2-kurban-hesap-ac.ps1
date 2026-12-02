#Requires -RunAsAdministrator
# Faz 2 - Bilerek ZAYIF parolali bir test hesabi olusturur.
# Amac: basarili brute force (T1110 -> T1078) senaryosunu guvenli sekilde canlandirmak.
# Hesap: test / Welcome1  (ikisi de wordlist'lerimizde var, bu yuzden hydra bulacak)
# RDP ile girebilmesi icin "Remote Desktop Users" grubuna eklenir (SID S-1-5-32-555, dil bagimsiz).
# Temizlik: faz2-kurban-hesap-sil.ps1
# Calistirma: Set-ExecutionPolicy -Scope Process Bypass -Force; & \\VBoxSvr\socscripts\faz2-kurban-hesap-ac.ps1

$ErrorActionPreference = 'Stop'
$user = 'test'
$pass = ConvertTo-SecureString 'Welcome1' -AsPlainText -Force

Write-Host "== Zayif test hesabi olusturuluyor ==" -ForegroundColor Cyan

if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) {
    Set-LocalUser -Name $user -Password $pass
    Enable-LocalUser -Name $user
    Write-Host "[OK] '$user' zaten vardi; parolasi 'Welcome1' olarak ayarlandi ve etkinlestirildi"
} else {
    New-LocalUser -Name $user -Password $pass -FullName 'Test Hesabi (lab)' -Description 'SOC lab - zayif parola testi' -PasswordNeverExpires | Out-Null
    Write-Host "[OK] '$user' hesabi olusturuldu (parola: Welcome1)"
}

# Remote Desktop Users grubuna ekle (dil bagimsiz SID)
$rdpGroup = (Get-LocalGroup -SID 'S-1-5-32-555').Name
if (-not (Get-LocalGroupMember -Group $rdpGroup -Member $user -ErrorAction SilentlyContinue)) {
    Add-LocalGroupMember -Group $rdpGroup -Member $user
}
Write-Host "[OK] '$user' '$rdpGroup' grubuna eklendi (RDP ile girebilir)"

Write-Host ""
Write-Host "[HAZIR] Zayif hesap aktif. Artik brute force bu hesabi bulabilir." -ForegroundColor Green
Write-Host "        Test bitince faz2-kurban-hesap-sil.ps1 ile sil." -ForegroundColor Yellow
