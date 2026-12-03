# Incident Ticket — INC-BOTSV3-01

> Threat-hunt write-up on the Splunk **BOTS v3** dataset (practice/training data, Frothly org).

| Field | Value |
|---|---|
| **Ticket ID** | INC-BOTSV3-01 |
| **Title** | Username Enumeration Against Frothly Forum (MyBB) |
| **Detected (UTC)** | 2018-08-20 09:04 – 15:17 |
| **Analyst (L1)** | Ayça Su |
| **Status** | Closed (monitoring) |
| **Classification** | True Positive |
| **Severity** | Medium |
| **MITRE ATT&CK** | [T1589](https://attack.mitre.org/techniques/T1589/) — Gather Victim Identity Information (Reconnaissance) |
| **Affected asset** | Frothly web/forum server |
| **Source** | 172.16.0.149 |

## 1. Summary

172.16.0.149 adlı dış IP, Frothly'nin forum sitesinde (MyBB) otomatik olarak **var olan kullanıcı adlarını tespit etmeye** çalıştı — kayıt formundaki "kullanıcı adı müsait mi?" servisini **38 kez** kötüye kullandı. Bu bir **saldırı öncesi keşif** aktivitesidir; şu ana kadar **başarılı bir hesap ele geçirme kanıtı yoktur**.

## 2. Investigation & Evidence

Zaman aralığı: **All time** · index=botsv3 · sourcetype=access_combined

| # | Question | Query | Finding |
|---|---|---|---|
| 1 | En çok istek atan IP kim? | `index=botsv3 sourcetype=access_combined \| stats count by clientip \| sort -count` | **172.16.0.149 = 2818 istek** (ikincinin ~3 katı, baseline'dan sapma) |
| 2 | Hata mı üretiyor? | `... clientip=172.16.0.149 \| stats count by status` | 200×2624, 304×155, 404×39 → çoğu başarılı, **kör tarayıcı değil** |
| 3 | GET mi POST mu? | `... clientip=172.16.0.149 \| stats count by method` | **GET 2758 / POST 60** → giriş brute-force paterni değil |
| 4 | POST'lar nereye gidiyor? | `... clientip=172.16.0.149 method=POST \| top uri` | **38× `/xmlhttp.php?action=username_availability`**, 22× `/member.php` |
| 5 | Hangi aracı kullanıyor? | `... clientip=172.16.0.149 \| top useragent` | User-Agent **"Mozilla"** — otomatik ama kimliğini normal tarayıcı gibi gizlemiş |
| 6 | member.php POST'ları kimden, başarılı mı? | `... uri="/member.php*" method=POST \| stats count by clientip status` | Sadece **172.16.0.149**, hepsi 200 → forumdaki tüm hareket tek aktörden |

**Teknik not:** `xmlhttp.php?action=username_availability`, MyBB'de yalnızca **kayıt formunda** çağrılan "bu kullanıcı adı müsait mi?" servisidir. Normalde 1 kez çağrılır; burada 38 kez → var olan kullanıcı adlarının sistematik olarak sayımı (enumeration). Denenen kullanıcı adlarının tam listesi POST gövdesinde olup bu veri setinde (`stream:http`) eksik olduğundan çıkarılamadı.

## 3. Impact

**Başarılı bir giriş görülmedi** — saldırgan IP'sinden sisteme oturum açıldığına dair kanıt yok; foruma yapılan POST'lar da ele geçirme göstermiyor. Olay **keşif aşamasında** kaldı: saldırgan formu otomatik gezip var olan kullanıcı adlarını topladı. **Doğrudan hasar yok**, ancak asıl risk şu: elde edilen geçerli kullanıcı adları, bir sonraki adımda bu hesaplara **hedefli brute-force** için kullanılabilir — yani olay başarılı bir ele geçirmeye **zemin hazırlıyor**.

## 4. Verdict & Decision

- **True Positive.** Tek bir IP (172.16.0.149), "kullanıcı adı müsait mi?" servisini **38 kez** tetikleyerek var olan kullanıcı adlarını sistematik toplamaya çalıştı — normal kullanıcı davranışı değil, niyetli ve otomatik keşif.
- **Severity: Medium.** Olay yalnızca **keşif aşamasında**; başarılı giriş ya da parola denemesi/ele geçirme kanıtı yok. Hasar olmadığı için **Kritik değil**, ama brute-force'a zemin hazırladığı için **Low da değil**.
- **L1'de kapatıldı — izlemeye alınarak.** Medium saf keşif L1 yetkisindedir, eskalasyon gerekmez. Ancak 172.16.0.149 **izleme listesine** alınır: aynı IP'den brute-force ya da başarılı giriş görülürse **yeni ve daha yüksek severity'li bir ticket** açılır.

## 5. Recommended actions / Remediation

**Kısıtlama (Contain):**
1. 172.16.0.149'u firewall/WAF'ta **engelle**.

**Önleme (Prevent):**
2. `xmlhttp.php?action=username_availability` endpoint'ine **rate limit** uygula — 38 ardışık çağrıya izin verilmesi bir açıktır.
3. **Bilgi sızıntısını kapat:** servis bir kullanıcı adının var olup olmadığını net ele veriyor. Cevabı genelleştir / CAPTCHA ekle / kayıt akışını koruma altına al → enumeration etkisiz hale gelir (kök-neden düzeltmesi).

**Tespit (Detect):**
4. **Splunk alarmı ekle:** tek bir IP kısa pencerede `username_availability`'yi eşikten fazla çağırırsa tetiklen — böylece bu davranış bir dahaki sefere otomatik yakalanır.

## 6. Closure notes

Olay L1 tarafından kapatıldı (TP / Medium, saf keşif, ele geçirme yok). 172.16.0.149 izleme listesine alındı — aynı IP'den brute-force ya da başarılı giriş görülürse yeni ticket açılacak. Düzeltme önerileri (bkz. madde 5) ilgili ekibe iletildi. Kapatan: Ayça Su (L1), 2026-12-03.
