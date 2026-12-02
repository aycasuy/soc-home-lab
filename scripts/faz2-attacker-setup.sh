#!/usr/bin/env bash
# Faz 2 - Saldirgan makine (SOC101-Ubuntu) arac kurulumu.
# Hepsi standart siber guvenlik / pentest egitim araci. Sadece lab icinde (192.168.56.0/24) kullanilir.
#   nmap     : ag/port tarama        -> Splunk'ta tarama tespiti
#   hydra    : parola deneme (RDP/SMB) -> 4625 brute force tespiti
#   netexec  : SMB/WinRM numaralandirma -> lateral movement tespiti
#   smbclient/rdp client : baglanti testleri
set -u
LOG=/home/vboxuser/soc-lab-faz2-setup.log
exec > >(tee -a "$LOG") 2>&1
echo "===== $(date -Is) saldirgan arac kurulumu basladi ====="

export DEBIAN_FRONTEND=noninteractive
apt-get update -y 2>&1 | tail -2
# Her paketi tek tek kur: biri olmazsa digerleri yine kurulur
for pkg in nmap hydra smbclient freerdp2-x11 python3-pip pipx git; do
  if apt-get install -y "$pkg" >/dev/null 2>&1; then echo "  kuruldu: $pkg"; else echo "  OLMADI : $pkg"; fi
done

# netexec (eski adi crackmapexec) - pipx ile kullanici alanina
sudo -u vboxuser bash -lc 'export PATH=$HOME/.local/bin:$PATH; pipx ensurepath >/dev/null 2>&1; pipx install netexec 2>&1 | tail -2' || echo "  netexec pipx olmadi (opsiyonel)"

echo "--- surumler ---"
for t in nmap hydra smbclient xfreerdp; do printf "%-10s %s\n" "$t" "$(command -v "$t" || echo yok)"; done
sudo -u vboxuser bash -lc 'command -v nxc netexec 2>/dev/null | head -1 || echo "netexec: ~/.local/bin kontrol et"'

# Kucuk parola listesi (brute force testi icin) - gercek sifreyi EN SONA koyuyoruz ki hydra bulsun
mkdir -p /home/vboxuser/wordlists
cat > /home/vboxuser/wordlists/passwords.txt <<'X'
123456
password
admin
Welcome1
Summer2024
P@ssw0rd
letmein
qwerty
X
chown -R vboxuser:vboxuser /home/vboxuser/wordlists
echo "parola listesi: /home/vboxuser/wordlists/passwords.txt ($(wc -l < /home/vboxuser/wordlists/passwords.txt) satir)"

chown vboxuser:vboxuser "$LOG"
echo "===== $(date -Is) kurulum bitti ====="
