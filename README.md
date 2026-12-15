# Crypton PathFinder

> Salt okunur Active Directory saldırı yolu analizcisi — BloodHound tarzı, istismar yok.

![Saldırı yolları](docs/screenshot-yollar.png)

LDAP ile üyelikleri, ACL’leri, yetki devrini ve GPO bağlantılarını okur; Domain Admins gibi yüksek değerli hedeflere giden yolları Türkçe açıklama + düzeltme ile gösterir. **Hiçbir şeyi istismar etmez veya değiştirmez.**

## Öne çıkanlar

- Kenarlar: MemberOf, GenericAll/Write, WriteDacl/Owner, DCSync, GPO, RBCD, AdminSDHolder…
- Kerberoast / AS-REP bayrakları, Protected Users
- En kısa yollar, blast radius, risk sıralaması
- CSV / Markdown / HTML; CLI `--analyze`

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonPathFinder.exe
```

Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yetkili kullanım

Yalnızca yazılı yetkiniz olan AD ormanlarında, salt okunur hesapla kullanın.
