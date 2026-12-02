#!/usr/bin/env bash
# Splunk daha once root ile calistirildigi icin kalan root'a ait dosyalari splunk kullanicisina devreder.
set -u
LOG=/home/socadmin/soc-lab/faz1-fix.log
exec > >(tee -a "$LOG") 2>&1
echo "===== $(date -Is) izin duzeltme basladi ====="
systemctl stop Splunkd
echo "root'a ait dosya sayisi (once): $(find /opt/splunk -not -user splunk | wc -l)"
chown -R splunk:splunk /opt/splunk
echo "root'a ait dosya sayisi (sonra): $(find /opt/splunk -not -user splunk | wc -l)"
systemctl reset-failed Splunkd
systemctl start Splunkd
echo "Splunk aciliyor, portlar bekleniyor..."
for i in $(seq 1 60); do
  ss -tln | grep -q ':8000 ' && break
  sleep 3
done
systemctl --no-pager status Splunkd | head -4
ss -tlnp | grep -E ':(8000|8089|9997) ' || echo "UYARI: Splunk portlari acik degil"
chown socadmin:socadmin "$LOG"
echo "===== $(date -Is) izin duzeltme bitti ====="
