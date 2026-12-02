# Incident Ticket — INC-20261202-02

| Field | Value |
|---|---|
| **Ticket ID** | INC-20261202-02 |
| **Title** | Successful RDP Brute Force — Account `test` Compromised |
| **Detected (UTC)** | 2026-12-02 19:54 |
| **Analyst (L1)** | Ayça Su |
| **Status** | Escalated to L2/L3 |
| **Classification** | True Positive |
| **Severity** | Critical |
| **MITRE ATT&CK** | [T1110](https://attack.mitre.org/techniques/T1110/) → [T1078](https://attack.mitre.org/techniques/T1078/) (Brute Force → Valid Accounts) |
| **Affected asset** | soclab (192.168.56.102) |
| **Source** | 192.168.56.103 |

## 1. Summary

Aynı IP'den (192.168.56.103) gelen saldırgan, daha önce başarısız olan brute force'u bu sefer **başarıyla gerçekleştirdi**. `test` hesabının zayıf parolası ele geçirildi ve saldırgan sisteme giriş yaptı (EventCode 4624). Bu, doğrulanmış bir hesap ele geçirme olayıdır.

## 2. Investigation & Evidence

| Question | Query | Finding |
|---|---|---|
| Başarısız girişler | `index=windows EventCode=4625` | 47 başarısız giriş, 192.168.56.103'ten, ~19:54 |
| **Başarılı oldu mu?** | `index=windows EventCode=4624 IpAddress="192.168.56.103"` | **1 başarılı giriş — `test` hesabı, LogonType 3** |
| Korelasyon | `(4625 OR 4624) \| stats count(eval(...)) ... \| where fails>10 AND success>0` | 47 fail + 1 success aynı IP/pencere → **ele geçirme doğrulandı** |

Ele geçen hesap: **`test`** · Giriş tipi: **3 (ağ üzerinden, uzaktan)** · Kaynak: **192.168.56.103**

## 3. Impact

**İhlal gerçekleşti.** Saldırgan geçerli bir hesapla (`test`) sisteme giriş yaptı. Bu bir başlangıç erişimidir (T1078); saldırganın giriş sonrası ne yaptığı henüz araştırılmadı (bkz. madde 5).

## 4. Verdict & Decision

- **True Positive.** Aynı saldırgan IP'si bu sefer girişi gerçekleştirdi.
- **Severity: Critical.** Başarılı giriş (4624) olduğu için olay "girişim" değil "ihlal"dir; saldırgan hâlâ erişebilir durumda.
- **Escalate edildi (L2/L3).** Başarılı bir giriş L1'in yetkisini aşar; doğrulanmış ele geçirme derin inceleme ve müdahale gerektirir, üst yetkililere iletilmelidir.

## 5. Recommended actions / Remediation

**Önce kısıtlama (Contain):**
1. Ele geçirilen `test` hesabını **derhal devre dışı bırak**.
2. Gerekirse makineyi ağdan izole et.

**Sonra temizleme (Eradicate):**
3. `test` hesabının parolasını sıfırla.
4. Saldırgan IP'sini (192.168.56.103) firewall'da engelle.
5. RDP'yi kapat.

**En son araştırma (Hunt):**
6. Saldırgan içeri girdikten sonra ne yaptığını araştır — `test` hesabının 4624 sonrası aktivitesi: çalıştırılan süreçler (4688), yeni hesap açılması (4720), kalıcılık, yanal hareket.

## 6. Closure notes

Olay L2/L3'e iletildi. L1 tarafından ilk kısıtlama önerileri yapıldı. Giriş sonrası aktivite incelemesi (madde 5.6) devam ediyor — ayrı bir hunting görevi olarak ele alınacak.
