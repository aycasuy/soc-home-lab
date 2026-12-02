# Incident Ticket — INC-20261202-01

| Field | Value |
|---|---|
| **Ticket ID** | INC-20261202-01 |
| **Title** | Multiple Failed RDP Logons — Brute Force Attempt |
| **Detected (UTC)** | 2026-12-02 19:16 |
| **Analyst (L1)** | Ayça Su |
| **Status** | Closed |
| **Classification** | True Positive |
| **Severity** | Medium-High |
| **MITRE ATT&CK** | [T1110](https://attack.mitre.org/techniques/T1110/) — Brute Force (Credential Access) |
| **Affected asset** | soclab (192.168.56.102) |
| **Source** | 192.168.56.103 |

## 1. Summary

192.168.56.103 IP'sinden soclab makinesine bir brute force saldırısı gerçekleşti. 6 farklı hesaba parola deneme girişi yapıldı (EventCode 4625). Tüm denemeler aynı dakika içinde ve tek kaynaktan geldi.

## 2. Investigation & Evidence

| Question | Query | Finding |
|---|---|---|
| Kaynak ve hacim | `index=windows EventCode=4625` | 48 başarısız giriş, hepsi 192.168.56.103'ten, 19:16 içinde |
| Hedef hesaplar | `index=windows EventCode=4625 \| stats count by TargetUserName` | 6 farklı kullanıcı, her birine 8 deneme → kör deneme (brute force) |
| Logon tipi | `... \| stats count by LogonType` | Tip 3 (ağ üzerinden kimlik doğrulama — uzaktan saldırı) |
| **Başarılı oldu mu?** | `index=windows EventCode=4624 IpAddress="192.168.56.103"` | **0 sonuç — başarılı giriş yok, ihlal yok** |

Ek bağlam: 48 başarısız giriş tek bir dakikaya sıkışmış = makine hızı, insan hatası değil.

## 3. Impact

İhlal yok. Saldırgan 48 denemenin hiçbirini tutturamadı (0 başarılı giriş). Makine ele geçirilmedi, yanal hareket yok.

## 4. Verdict & Decision

- **True Positive.** 6 farklı hesaba, aynı dakikada, tek kaynaktan, hepsi başarısız girişler = bilinçli bir otomatik saldırı, gürültü değil.
- **Severity: Medium-High.** Girişler başarılı olmadığı için etki düşük; ancak saldırı gerçek ve RDP açık olduğundan tekrar olasılığı yüksek.
- **Escalate edilmedi (L1'de kapatıldı).** Saldırı başarısız ve kaynak dışarıdan bir saldırgan; bu severity için saldırgan IP'sini firewall'da engellemek yeterli. Başarılı bir giriş (4624) olsaydı veya kaynak içeriden gelseydi L2/L3'e çıkarılırdı.

## 5. Recommended actions / Remediation

1. Saldırgan IP'sini (192.168.56.103) firewall'da engelle.
2. RDP'yi kapat (gerekmiyorsa dışarı açık kalmamalı) — `scripts/faz2-rdp-kapat.ps1`.
3. Aynı IP'den tekrar giriş denemesi olup olmadığını izlemeye devam et.

## 6. Closure notes

İnceleme tamamlandı, ihlal bulunmadı. Aksiyonlar önerildi, ticket L1 tarafından kapatıldı. Aynı kaynaktan yeni 4625 görülürse yeniden açılacak.
