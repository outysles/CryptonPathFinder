<p align="center">
  <img src="docs/readme-hero.png" alt="Crypton PathFinder" width="100%">
</p>

# Crypton PathFinder

> Active Directory saldırı yolu analizi — istismar yok

Crypton PathFinder, AD'yi salt okunur LDAP ile okuyup üyelik, ACL, yetki devri ve GPO ilişkilerinden bir saldırı grafiği kurar. Ayrıcalıksız hesaplardan Domain Admins gibi yüksek değerli hedeflere giden en kısa yolları, her adım için Türkçe risk açıklaması ve düzeltmeyle gösterir.

## Öne çıkanlar

- **17 kenar türü:** MemberOf, GenericAll/Write, WriteDacl/Owner, Owns, AllExtendedRights, ForceChangePassword, AddMember, DCSync, GPO düzenleme/bağlantı, Contains, kısıtlı/kısıtsız yetki devri, RBCD, AdminSDHolder
- **Her kenar için** MITRE ATT&CK, Türkçe açıklama ve somut düzeltme
- **Yüksek değerli hedefler ve Katman 0:** Domain/Enterprise/Schema Admins, DC'ler, Administrators, Operators grupları, DnsAdmins, Key Admins, etki alanı nesnesi
- **Ters BFS ile en kısa yollar,** blast radius ve riskli ilke sıralaması
- **Hesap bayrakları:** Kerberoast / AS-REP edilebilir, kısıtsız yetki devri, adminCount, Protected Users
- **Yol görselleştirme** ve HTML / Markdown / CSV raporlar

## Komut satırı

```text
CryptonPathFinder.exe --analyze [--server <dc>] [--ldaps] [--report <yol.md|.html|.csv>] [--demo]
```

Çıkış kodu: `0` Domain Admins'e yol yok · `1` yol var · `2` hata (CI / otomasyona uygun).

## Güvenlik ve sınırlar

- Yalnızca LDAP `SearchRequest`: istismar, değişiklik veya Kerberos bileti isteme yok
- Dizin verisi yalnızca siz dışa aktarırsanız diske yazılır; telemetri yok
- Sınırlar: Deny ACE'ler değerlendirilmez, oturum / yerel yönetici verisi toplanmaz, tek etki alanı
- Belgelere göre araç henüz gerçek bir AD ortamında test edilmemiştir

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonPathFinder.exe
```

Derleme için .NET 10 SDK gerekir. Ayrıntılı kullanım: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yetkili kullanım

Yalnızca size ait veya yazılı yetkiniz olan sistemlerde kullanın. Araç savunma, denetim ve farkındalık amaçlıdır; kötüye kullanım sorumluluğu kullanıcıya aittir.

---

<sub>.NET 10 · WPF · Türkçe arayüz · Crypton araç ailesinin bir parçasıdır.</sub>
