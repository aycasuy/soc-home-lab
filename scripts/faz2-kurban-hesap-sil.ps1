#Requires -RunAsAdministrator
# Faz 2 - Test icin olusturulan zayif 'test' hesabini SILER.
# Calistirma: Set-ExecutionPolicy -Scope Process Bypass -Force; & \\VBoxSvr\socscripts\faz2-kurban-hesap-sil.ps1

$user = 'test'
if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) {
    Remove-LocalUser -Name $user
    Write-Host "[OK] '$user' hesabi silindi." -ForegroundColor Green
} else {
    Write-Host "[BILGI] '$user' hesabi zaten yok." -ForegroundColor Yellow
}
