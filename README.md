# Crypton PathFinder

**Salt okunur** Active Directory saldırı yolu analizcisi (BloodHound tarzı) — yetkili iç güvenlik değerlendirmeleri için.
LDAP ile üyelikleri, ACL'leri, yetki devrini ve GPO bağlantılarını okur; Domain Admins gibi yüksek değerli hedeflere giden
ayrıcalık yükseltme **yollarını** gösterir ve her adım için Türkçe açıklama + düzeltme önerir. **Hiçbir şeyi istismar etmez veya değiştirmez.**

![Saldırı yolları](docs/screenshot-yollar.png)

## Özellikler

- Salt okunur LDAP (System.DirectoryServices.Protocols): sayfalı arama, Kerberos imzalama/şifreleme veya LDAPS, isteğe bağlı kaydedilebilir/düzenlenebilir farklı kimlik bilgisi (Windows DPAPI ile şifreli)
- Kenarlar: MemberOf, GenericAll, GenericWrite, WriteDacl, WriteOwner, AllExtendedRights, ForceChangePassword, AddMember, Owns, DCSync,
  GPO düzenleme / GPO bağlantısı / OU kapsama, kısıtlı / RBCD / kısıtsız yetki devri, AdminSDHolder yayılımı
- Düğüm bayrakları: Kerberoast ve AS-REP edilebilir hesaplar, adminCount, Protected Users (iç içe, LDAP_MATCHING_RULE_IN_CHAIN)
- En kısa saldırı yolları (başlangıç: geniş gruplar, tüm ayrıcalıksız ilkeler, roast edilebilir hesaplar veya seçili ilke)
- Hedef başına etki alanı (blast radius) ve en riskli ayrıcalıksız ilkelerin sıralaması
- Yol çizimi (düğüm–ok zinciri) + adım kartları (MITRE ATT&CK, açıklama, düzeltme)
- CSV (enjeksiyona karşı güvenli), Markdown ve HTML rapor; CLI: `--analyze` (Domain Admins'e yol varsa çıkış kodu 1)

## Derleme

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1      # testler + dist\CryptonPathFinder.exe (self-contained, tek dosya)
```

.NET 10 SDK gerekir (`%LOCALAPPDATA%\Microsoft\dotnet` varsa build.ps1 onu öne alır). Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md).

## Sınırlamalar

Oturum ve yerel yönetici verisi toplanmaz (BloodHound bunun için SharpHound ajanını kullanır); yalnızca LDAP'tan türetilebilen yollar
analiz edilir. Deny ACE'leri, devralma engelleme ve GPO filtreleme değerlendirilmez. Gerçek AD ortamında henüz test edilmedi.
