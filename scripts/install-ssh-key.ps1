# SOC lab SSH anahtarini SOC-SPLUNK VM'ine yukler.
# Sifreyi bir kez sorar (socadmin kullanicisinin sifresi). Sifre sadece ssh'a gider.
$pub = Get-Content "$env:USERPROFILE\.ssh\soclab_ed25519.pub" -Raw
Write-Host ""
Write-Host ">>> socadmin@192.168.56.10 sifresini gir (yazarken gorunmez):" -ForegroundColor Cyan
$pub | ssh -o StrictHostKeyChecking=accept-new socadmin@192.168.56.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && sort -u -o ~/.ssh/authorized_keys ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && echo ANAHTAR_YUKLENDI"
Write-Host ""
Write-Host ">>> Test (sifre sormamali):" -ForegroundColor Cyan
ssh -o BatchMode=yes soc-splunk "echo SSH_ANAHTAR_CALISIYOR: `$(hostname)"
