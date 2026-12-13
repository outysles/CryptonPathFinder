# Crypton PathFinder — Kullanım kılavuzu

Crypton PathFinder, Active Directory için **salt okunur** bir saldırı yolu analizcisidir (BloodHound tarzı). Etki alanını LDAP arama
istekleriyle okur, üyelikleri, nesne izinlerini (ACL), yetki devrini ve GPO bağlantılarını bir yönlü grafiğe dönüştürür ve
Domain Admins gibi **yüksek değerli hedeflere** giden ayrıcalık yükseltme yollarını gösterir. Amaç bu yolları **kapatmanızdır**.

> Yalnızca **yetkili** iç güvenlik değerlendirmelerinde kullanın. Raporlar hassas bilgi içerir.

## Ne yapar, ne yapmaz

| Yapar | Yapmaz |
|---|---|
| LDAP arama (SearchRequest), sayfalı, imzalı/şifreli (veya LDAPS) | AD'de herhangi bir değişiklik |
| nTSecurityDescriptor (sahip + DACL) çözümleme | İstismar, kod çalıştırma |
| Grafik ve en kısa yol hesaplama (yerel) | Kerberos bileti isteme/üretme |
| CSV / Markdown / HTML rapor | Kimlik bilgisi / parola özeti okuma |
| | Telemetri, ağ üzerinden veri gönderme |

## Bağlanma

1. **Geçerli etki alanı**: oturum açmış Windows kullanıcısıyla, bilgisayarın etki alanına bağlanır.
2. **Belirli DC / etki alanı**: `dc01.ornek.local` veya `ornek.local` girin (etki alanına katılmamış makineler için).
3. **LDAPS (636)**: işaretli değilse LDAP 389 üzerinde Kerberos/Negotiate **imzalama + şifreleme** kullanılır.
4. **Farklı kimlik bilgisi**: kutunun yanındaki **Ayarla / Düzenle** bağlantısı bir pencere açar: `ETKİALANI\kullanici` veya UPN ve parola. Bilgiler Windows DPAPI (yalnızca bu Windows kullanıcısı) ile şifrelenip veri klasöründe saklanır; günlüğe veya rapora yazılmaz. Düzenlerken parolayı boş bırakırsanız kayıtlı parola korunur; **Kayıtlı kimlik bilgisini sil** ile kaldırılır. Kutunun işaretini kaldırmak oturum kullanıcısıyla bağlanır ancak kaydı silmez. Bağlantı modu, DC/etki alanı ve LDAPS seçimi de bir sonraki açılışta geri yüklenir.
5. **Bağlan ve analiz et**. Standart bir etki alanı kullanıcısı yeterlidir; yönetici yetkisi gerekmez.

## Ekranlar

- **Saldırı yolları**: Başlangıç kümesi seçin —
  *Domain Users / Authenticated Users / Everyone*, *Tüm ayrıcalıksız ilkeler*, *Kerberoast / AS-REP edilebilir hesaplar* veya *Seçili ilke*
  (ad yazıp **Uygula**). Hedef olarak tüm yüksek değerli hedefleri veya birini seçin; arama kutusu yolda geçen ad/hak türüne göre süzer.
  Seçili yol, düğüm–ok çizimi ve adım adım kartlar olarak gösterilir: her adımda hak türü, MITRE ATT&CK tekniği, sade Türkçe risk açıklaması
  ve **somut düzeltme** bulunur.
- **Hedefler**: Yüksek değerli hedefler (Domain/Enterprise/Schema Admins, Administrators, DC'ler, etki alanı nesnesi, Backup/Account/Server/Print
  Operators, DnsAdmins, Key Admins) ve her birine ulaşabilen ayrıcalıksız ilke sayısı (blast radius). Bir hedef seçince ulaşabilen ilkeler ve en kısa yolları listelenir.
- **Riskli ilkeler**: Yönetici olmadığı hâlde yüksek değerli hedeflere ulaşabilen ilkeler, ulaşılan hedef sayısına göre sıralı. **Yolları göster** ile ilgili yollara geçilir.
- **Kapsam ve gizlilik**: Toplanan veriler, sınırlamalar ve veri klasörü.

Özet şeridindeki rapor düğmeleri o an listelenen yolları **HTML**, **Markdown** veya **CSV** olarak kaydeder. CSV hücreleri formül enjeksiyonuna karşı kaçışlanır.

## Kenar türleri

| Kenar | Anlamı | MITRE |
|---|---|---|
| Üyesi (MemberOf) | Grup haklarını devralır | — |
| GenericAll | Tam denetim | T1098 |
| GenericWrite | Öznitelik yazma | T1098 |
| WriteDacl / WriteOwner / Sahibi | İzin listesini/sahibi değiştirebilir | T1222 |
| Tüm genişletilmiş haklar / Parola sıfırlama | Parolayı bilmeden sıfırlayabilir | T1098 |
| Üye ekleme | Gruba (kendini) ekleyebilir | T1098.007 |
| DCSync | Etki alanı çoğaltma hakları | T1003.006 |
| GPO düzenleme / GPO bağlantısı / Kapsar | GPO → OU → nesne zinciri | T1484.001 |
| Kısıtlı / kaynak tabanlı (RBCD) / kısıtsız yetki devri | Başkası adına kimlik doğrulama | T1558 |
| AdminSDHolder yayılımı | AdminSDHolder izinleri korunan gruplara kopyalanır | T1098 |

## Komut satırı

```
CryptonPathFinder.exe --analyze [--server <dc>] [--ldaps] [--report rapor.html|.md|.csv] [--demo]
```

Oturum açmış kullanıcıyla çalışır (parola komut satırından alınmaz). Çıkış kodları: **0** = ayrıcalıksız ilkeden Domain Admins'e yol yok,
**1** = yol var, **2** = hata. `--demo` sentetik demo verisini kullanır. Örnek: `CryptonPathFinder.exe --analyze --report C:\rapor\pf.html`

## Veri ve gizlilik

- Bağlantı ayarları (parola hariç) `%APPDATA%\Crypton\PathFinder\settings.json` dosyasında; `CRYPTON_PF_DATA_DIR` ortam değişkeniyle değiştirilebilir.
- Dizin verisi diske yazılmaz; yalnızca siz dışa aktarırsanız rapor dosyası oluşur.
- `CRYPTON_PF_DEMO=1` ortam değişkeni, açılışta **sentetik** demo verisini yükler (ekranda "DEMO VERİSİ" yazar).

## Sınırlamalar

- **Oturum (session) ve yerel yönetici verisi toplanmaz.** BloodHound bunları SharpHound gibi uç noktalara bağlanan bir toplayıcıyla alır;
  PathFinder yalnızca LDAP'tan türetilebilen ilişkilere odaklanır. Bu yüzden "X bilgisayarında oturum açmış yönetici" türü yollar görünmez.
- Reddetme (deny) ACE'leri, OU'da devralma engelleme, GPO güvenlik filtreleme / WMI filtreleri değerlendirilmez → olası yanlış pozitifler.
- Tek etki alanı okunur; ormanlar arası güvenler, ADCS (sertifika şablonları), LAPS/gMSA okuma hakları ve sınıflar arası ayrıntılı özellik hakları kapsam dışıdır.
- `memberOf` ile okunan çok büyük grup üyeliklerinde (aralıklı alma gerektiren durumlar) eksik kenar olabilir.
- Gerçek bir AD ortamında henüz test edilmemiştir; çekirdek mantık sentetik verilerle birim testlerinden geçmiştir.
