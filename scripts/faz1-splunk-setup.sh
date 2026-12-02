#!/usr/bin/env bash
# Faz 1 - SOC-SPLUNK hazirlik betigi (root olarak calisir)
#  1) Kullanilmayan LVM alanini / bolumune ekler
#  2) Lab app'i: 9997 receiving + windows/sysmon/linux index'leri
#  3) UFW: 8000 (web) ve 9997 (forwarder) sadece lab agindan
#  4) Splunk'i systemd ile acilista baslayacak sekilde ayarlar ve baslatir
set -u
LOG=/home/socadmin/soc-lab/faz1-setup.log
exec > >(tee -a "$LOG") 2>&1
echo "===== $(date -Is) Faz 1 kurulum basladi ====="

SPLUNK_HOME=/opt/splunk
APP=$SPLUNK_HOME/etc/apps/soc_lab_base
LAB_NET=192.168.56.0/24

echo "--- 1) Disk genisletme"
df -h /
FREE_PE=$(vgs --noheadings -o vg_free_count ubuntu-vg 2>/dev/null | tr -d ' ')
if [ "${FREE_PE:-0}" -gt 0 ]; then
  lvextend -l +100%FREE -r /dev/ubuntu-vg/ubuntu-lv
else
  echo "VG'de bos alan yok, atlandi"
fi
df -h /

echo "--- 2) Lab app: receiving + index'ler"
mkdir -p "$APP/local" "$APP/metadata"
cat > "$APP/local/app.conf" <<'X'
[install]
state = enabled

[ui]
is_visible = false
label = SOC Lab Base

[launcher]
description = SOC lab: forwarder receiving ve index tanimlari
X
cat > "$APP/local/inputs.conf" <<'X'
[splunktcp://9997]
disabled = 0
X
cat > "$APP/local/indexes.conf" <<'X'
[windows]
homePath   = $SPLUNK_DB/windows/db
coldPath   = $SPLUNK_DB/windows/colddb
thawedPath = $SPLUNK_DB/windows/thaweddb
maxTotalDataSizeMB = 5000

[sysmon]
homePath   = $SPLUNK_DB/sysmon/db
coldPath   = $SPLUNK_DB/sysmon/colddb
thawedPath = $SPLUNK_DB/sysmon/thaweddb
maxTotalDataSizeMB = 5000

[linux]
homePath   = $SPLUNK_DB/linux/db
coldPath   = $SPLUNK_DB/linux/colddb
thawedPath = $SPLUNK_DB/linux/thaweddb
maxTotalDataSizeMB = 3000
X
cat > "$APP/metadata/local.meta" <<'X'
[]
export = system
X
chown -R splunk:splunk "$APP"
ls -la "$APP/local"

echo "--- 3) UFW"
ufw allow from $LAB_NET to any port 8000 proto tcp comment 'Splunk Web (lab)'
ufw allow from $LAB_NET to any port 9997 proto tcp comment 'Splunk forwarder (lab)'
ufw allow from $LAB_NET to any port 8089 proto tcp comment 'Splunk mgmt (lab)'
ufw status numbered

echo "--- 4) Splunk boot-start + baslat"
if ! systemctl list-unit-files | grep -q '^Splunkd.service'; then
  $SPLUNK_HOME/bin/splunk stop >/dev/null 2>&1 || true
  $SPLUNK_HOME/bin/splunk enable boot-start -user splunk -systemd-managed 1 --answer-yes --no-prompt
fi
systemctl daemon-reload
systemctl enable Splunkd
systemctl restart Splunkd
for i in $(seq 1 60); do
  ss -tln | grep -q ':8000 ' && break
  sleep 3
done
systemctl --no-pager status Splunkd | head -5
echo "--- Dinleyen portlar"
ss -tlnp | grep -E ':(8000|8089|9997) ' || echo "UYARI: Splunk portlari acik degil"

chown socadmin:socadmin "$LOG"
echo "===== $(date -Is) Faz 1 kurulum bitti ====="
