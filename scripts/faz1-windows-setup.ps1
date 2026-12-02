#Requires -RunAsAdministrator
<#
  SOC Lab - Faz 1 - Windows endpoint kurulumu
  Calistirma (VM icinde, YONETICI PowerShell):
    Set-ExecutionPolicy -Scope Process Bypass -Force; & \\VBoxSvr\socscripts\faz1-windows-setup.ps1

  Yaptiklari:
    1) Splunk'a (192.168.56.10:9997) erisimi test eder
    2) Denetim (audit) politikalarini acar: logon, surec olusturma (+komut satiri),
       hesap/grup yonetimi, zamanlanmis gorev, servis kurulumu, policy degisikligi
    3) PowerShell Script Block Logging'i acar, log boyutlarini buyutur
    4) Sysmon'u SwiftOnSecurity config ile kurar  (Sysinternals EULA kabul edilir)
    5) Splunk Universal Forwarder 10.4.1 kurar      (Splunk lisansi kabul edilir)
    6) Security/System/Application/PowerShell/Defender -> index=windows,
       Sysmon -> index=sysmon olarak Splunk'a gonderir
  Tekrar calistirmak guvenlidir: kurulu olanlari yeniden kurmaz, ayarlari gunceller.
#>
param([string]$Indexer = '192.168.56.10', [int]$Port = 9997)

$ErrorActionPreference = 'Stop'
$Src  = $PSScriptRoot
$Inst = Join-Path $Src 'installers'
$Work = 'C:\SOC-Lab-Setup'
New-Item -ItemType Directory -Force $Work | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$Log = Join-Path $Src "logs\win-setup-$stamp.log"
try { Stop-Transcript | Out-Null } catch {}   # onceki yarim kalmis kayit varsa kapat
try { Start-Transcript -Path $Log | Out-Null } catch { $Log = "$Work\win-setup-$stamp.log"; Start-Transcript -Path $Log | Out-Null }
trap { Write-Host "HATA: $_" -ForegroundColor Red; try { Stop-Transcript | Out-Null } catch {}; break }

function Step($t) { Write-Host ""; Write-Host "=== $t" -ForegroundColor Cyan }
function Ok($t)   { Write-Host "  [OK] $t" -ForegroundColor Green }
function Warn($t) { Write-Host "  [!]  $t" -ForegroundColor Yellow }

Write-Host "Bilgisayar: $env:COMPUTERNAME  |  Kullanici: $env:USERNAME  |  $(Get-Date)"

# ---------------------------------------------------------------- 1
Step "1) Splunk baglanti testi ($Indexer`:$Port)"
$tcp = New-Object Net.Sockets.TcpClient
if ($tcp.ConnectAsync($Indexer, $Port).Wait(3000)) { Ok "Splunk 9997 portuna ulasiliyor" } else { throw "Splunk'a ulasilamiyor ($Indexer`:$Port). Ag ayarini kontrol et." }
$tcp.Close()

# ---------------------------------------------------------------- 2
Step "2) Denetim politikalari (dil bagimsiz GUID ile)"
$audit = [ordered]@{
  'Credential Validation'       = '{0CCE923F-69AE-11D9-BED3-505054503030}'
  'Logon'                       = '{0CCE9215-69AE-11D9-BED3-505054503030}'
  'Logoff'                      = '{0CCE9216-69AE-11D9-BED3-505054503030}'
  'Account Lockout'             = '{0CCE9217-69AE-11D9-BED3-505054503030}'
  'Special Logon'               = '{0CCE921B-69AE-11D9-BED3-505054503030}'
  'Other Logon/Logoff Events'   = '{0CCE921C-69AE-11D9-BED3-505054503030}'
  'Group Membership'            = '{0CCE9248-69AE-11D9-BED3-505054503030}'
  'Process Creation'            = '{0CCE922B-69AE-11D9-BED3-505054503030}'
  'User Account Management'     = '{0CCE9235-69AE-11D9-BED3-505054503030}'
  'Security Group Management'   = '{0CCE9237-69AE-11D9-BED3-505054503030}'
  'Other Object Access Events'  = '{0CCE9227-69AE-11D9-BED3-505054503030}'
  'File Share'                  = '{0CCE9224-69AE-11D9-BED3-505054503030}'
  'Security System Extension'   = '{0CCE9211-69AE-11D9-BED3-505054503030}'
  'Audit Policy Change'         = '{0CCE922F-69AE-11D9-BED3-505054503030}'
  'Sensitive Privilege Use'     = '{0CCE9228-69AE-11D9-BED3-505054503030}'
}
foreach ($k in $audit.Keys) {
  auditpol /set /subcategory:"$($audit[$k])" /success:enable /failure:enable | Out-Null
  if ($LASTEXITCODE -eq 0) { Ok $k } else { Warn "$k ayarlanamadi (kod $LASTEXITCODE)" }
}
# Alt kategori ayarlarinin eski tip politikayi ezmesi
New-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value 1 -PropertyType DWord -Force | Out-Null
# 4688 olaylarina komut satiri
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item $k -Force | Out-Null
New-ItemProperty $k -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord -Force | Out-Null
Ok "4688 olaylarinda komut satiri acik"

# ---------------------------------------------------------------- 3
Step "3) PowerShell Script Block Logging + log boyutlari"
$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item $k -Force | Out-Null
New-ItemProperty $k -Name EnableScriptBlockLogging -Value 1 -PropertyType DWord -Force | Out-Null
Ok "Script Block Logging (4104) acik"
wevtutil sl Security /ms:268435456
wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:134217728
Ok "Security 256 MB, PowerShell/Operational 128 MB"

# ---------------------------------------------------------------- 4
Step "4) Sysmon"
Copy-Item "$Inst\Sysmon\Sysmon64.exe", "$Inst\sysmonconfig.xml" $Work -Force
$sysmonExe = Join-Path $Work 'Sysmon64.exe'
$sysmonCfg = Join-Path $Work 'sysmonconfig.xml'
function Get-SysmonState {
  [pscustomobject]@{
    Svc  = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -like 'Sysmon*' -or $_.PathName -match '(?i)sysmon' })
    Drv  = @(Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -like 'SysmonDrv*' -or $_.PathName -match '(?i)sysmondrv' })
    Feat = $(try { (Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction Stop).State } catch { 'yok' })
  }
}
$s = Get-SysmonState
Write-Host ("  Teshis: servis=[{0}] yol=[{1}] durum=[{2}] | surucu=[{3}] | Windows yerlesik Sysmon ozelligi=[{4}]" -f `
  ($s.Svc.Name -join ','), ($s.Svc.PathName -join ';'), ($s.Svc.State -join ','), ($s.Drv.Name -join ','), $s.Feat)

if ($s.Svc.Count -gt 0) {
  # Zaten bir Sysmon var (eski kurulum / farkli ad / yerlesik) -> onun exe'si ile config'i guncelle
  $exe = ($s.Svc[0].PathName -replace '^"([^"]+)".*$', '$1') -replace '\s+-.*$', ''
  if (-not (Test-Path $exe)) { $exe = $sysmonExe }
  Write-Host "  Mevcut Sysmon bulundu ($($s.Svc[0].Name)) -> config guncelleniyor: $exe"
  & $exe -c $sysmonCfg | Out-Null
  if ($LASTEXITCODE -ne 0) { Warn "Config guncelleme kodu $LASTEXITCODE" } else { Ok "Mevcut Sysmon config'i guncellendi" }
  if ($s.Svc[0].State -ne 'Running') { Start-Service $s.Svc[0].Name -ErrorAction SilentlyContinue }
} else {
  if ($s.Drv.Count -gt 0) {
    Warn "Servissiz kalmis Sysmon surucusu var ($($s.Drv.Name -join ',')) -> temizleniyor"
    & $sysmonExe -u force | Out-Null
    foreach ($d in $s.Drv) { sc.exe delete $d.Name | Out-Null }
  }
  & $sysmonExe -accepteula -i $sysmonCfg | Out-Null
  $code = $LASTEXITCODE
  $s = Get-SysmonState
  if ($s.Svc.Count -eq 0) { throw "Sysmon kurulumu basarisiz (kod $code). Teshis satirini kontrol et." }
  Ok "Sysmon kuruldu (kod $code)"
}
wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:268435456
$s = Get-SysmonState
Ok "Sysmon servisi: $($s.Svc.Name -join ',') = $($s.Svc.State -join ',') | log boyutu 256 MB"

# ---------------------------------------------------------------- 5
Step "5) Splunk Universal Forwarder"
$UF = 'C:\Program Files\SplunkUniversalForwarder'
if (-not (Test-Path "$UF\bin\splunk.exe")) {
  $msi = Join-Path $Work 'splunkforwarder.msi'
  Copy-Item "$Inst\splunkforwarder-10.4.1-windows-x64.msi" $msi -Force
  $msiArgs = @('/i', "`"$msi`"", 'AGREETOLICENSE=Yes', "RECEIVING_INDEXER=`"$Indexer`:$Port`"",
            'USE_LOCAL_SYSTEM=1', 'LAUNCHSPLUNK=0', 'SERVICESTARTTYPE=auto',
            'SPLUNKUSERNAME=admin', 'GENRANDOMPASSWORD=1',
            '/qn', '/L*v', "`"$Work\uf-install.log`"")
  Write-Host "  Kuruluyor (1-3 dk)..."
  $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
  if ($p.ExitCode -notin 0, 3010) { throw "UF kurulumu basarisiz (kod $($p.ExitCode)). Log: $Work\uf-install.log" }
  Ok "Universal Forwarder kuruldu"
} else { Ok "Universal Forwarder zaten kurulu" }

# outputs.conf (MSI yazmadiysa)
$out = "$UF\etc\system\local\outputs.conf"
if (-not (Test-Path $out) -or -not (Select-String -Path $out -Pattern "$Indexer`:$Port" -Quiet)) {
  $o = "[tcpout]`r`ndefaultGroup = soc_lab`r`n`r`n[tcpout:soc_lab]`r`nserver = $Indexer`:$Port`r`n"
  [IO.File]::WriteAllText($out, $o, [Text.Encoding]::ASCII)
  Warn "outputs.conf elle yazildi"
}
Ok "Hedef: $Indexer`:$Port"

# ---------------------------------------------------------------- 6
Step "6) Log girdileri (inputs.conf)"
$app = "$UF\etc\apps\soc_lab_inputs\local"
New-Item -ItemType Directory -Force $app | Out-Null
$channels = [ordered]@{
  'Security'                                    = 'windows'
  'System'                                      = 'windows'
  'Application'                                 = 'windows'
  'Microsoft-Windows-PowerShell/Operational'    = 'windows'
  'Windows PowerShell'                          = 'windows'
  'Microsoft-Windows-Windows Defender/Operational' = 'windows'
  'Microsoft-Windows-Sysmon/Operational'        = 'sysmon'
}
$sb = New-Object Text.StringBuilder
foreach ($c in $channels.Keys) {
  [void]$sb.AppendLine("[WinEventLog://$c]")
  [void]$sb.AppendLine("disabled = 0")
  [void]$sb.AppendLine("index = $($channels[$c])")
  [void]$sb.AppendLine("renderXml = true")
  [void]$sb.AppendLine("evt_resolve_ad_obj = 0")
  [void]$sb.AppendLine("checkpointInterval = 5")
  [void]$sb.AppendLine("")
}
[IO.File]::WriteAllText("$app\inputs.conf", $sb.ToString(), [Text.Encoding]::ASCII)
Ok "$($channels.Count) kanal tanimlandi"

Restart-Service SplunkForwarder -ErrorAction SilentlyContinue
if ((Get-Service SplunkForwarder).Status -ne 'Running') { Start-Service SplunkForwarder }
Ok "SplunkForwarder servisi: $((Get-Service SplunkForwarder).Status)"

# ---------------------------------------------------------------- 7
Step "7) Dogrulama"
whoami /all | Out-Null          # Sysmon EID 1 + 4688 test olayi uretir
$ok = $false
for ($i = 0; $i -lt 20; $i++) {
  if (Get-NetTCPConnection -RemoteAddress $Indexer -RemotePort $Port -State Established -ErrorAction SilentlyContinue) { $ok = $true; break }
  Start-Sleep 3
}
if ($ok) { Ok "Forwarder Splunk'a BAGLANDI ($Indexer`:$Port)" } else { Warn "Forwarder henuz baglanmadi; $UF\var\log\splunk\splunkd.log dosyasina bak" }
Get-Service Sysmon*, SplunkForwarder | Format-Table Name, Status, StartType -AutoSize | Out-String | Write-Host

Write-Host ""
Write-Host "BITTI. Log: $Log" -ForegroundColor Green
Stop-Transcript | Out-Null
