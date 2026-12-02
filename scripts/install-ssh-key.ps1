# SOC lab SSH anahtarini bir lab VM'ine yukler ve ~/.ssh/config'e kisa ad ekler.
# Kullanim:
#   .\install-ssh-key.ps1                                   # varsayilan: soc-splunk
#   .\install-ssh-key.ps1 -Alias soc-attacker -HostIp 192.168.56.103 -User vboxuser
# Sifreyi bir kez sorar. Sifre sadece ssh'a gider.
param(
  [string]$Alias  = 'soc-splunk',
  [string]$HostIp = '192.168.56.10',
  [string]$User   = 'socadmin'
)
$key = "$env:USERPROFILE\.ssh\soclab_ed25519"
if (-not (Test-Path $key)) { ssh-keygen -t ed25519 -f $key -N '""' -C "soc-lab" -q }

$cfg = "$env:USERPROFILE\.ssh\config"
if (-not (Test-Path $cfg) -or -not (Select-String -Path $cfg -Pattern "^Host $Alias$" -Quiet)) {
  Add-Content -Path $cfg -Encoding ascii -Value @"

Host $Alias
    HostName $HostIp
    User $User
    IdentityFile ~/.ssh/soclab_ed25519
    IdentitiesOnly yes
"@
}

$pub = Get-Content "$key.pub" -Raw
Write-Host ""
Write-Host ">>> $User@$HostIp sifresini gir (yazarken gorunmez):" -ForegroundColor Cyan
$pub | ssh -o StrictHostKeyChecking=accept-new "$User@$HostIp" "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && sort -u -o ~/.ssh/authorized_keys ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && echo ANAHTAR_YUKLENDI"
Write-Host ""
Write-Host ">>> Test (sifre sormamali):" -ForegroundColor Cyan
ssh -o BatchMode=yes $Alias "echo SSH_ANAHTAR_CALISIYOR: `$(hostname)"
