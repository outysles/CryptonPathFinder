using System.Security.AccessControl;

namespace Crypton.PathFinder.Core;

public enum EdgeKind
{
    MemberOf,
    GenericAll,
    GenericWrite,
    WriteDacl,
    WriteOwner,
    AllExtendedRights,
    ForceChangePassword,
    AddMember,
    Owns,
    DCSync,
    GpoEdit,
    GpLink,
    Contains,
    AllowedToDelegate,
    AllowedToAct,
    UnconstrainedDelegation,
    AdminSdHolder,
}

/// <summary>Kenar türünün kullanıcıya gösterilen açıklaması. Açıklamalar kavramsaldır; istismar adımı içermez.</summary>
public sealed record EdgeInfo(EdgeKind Kind, string Label, string Mitre, string Explanation, string Remediation);

public static class EdgeCatalog
{
    private static readonly Dictionary<EdgeKind, EdgeInfo> Map = new EdgeInfo[]
    {
        new(EdgeKind.MemberOf, "Üyesi", "—",
            "Grup üyeliği: üye, grubun sahip olduğu tüm hak ve yetkileri devralır (iç içe gruplar dahil).",
            "Gereksiz üyeliği kaldırın; iç içe grup zincirlerini sadeleştirin ve düzenli olarak gözden geçirin."),
        new(EdgeKind.GenericAll, "Tam denetim (GenericAll)", "T1098",
            "Nesne üzerinde tam denetim: bu hak, hedef hesabın parolasını sıfırlamaya, grup üyeliğini veya nesnenin özniteliklerini değiştirmeye izin verir.",
            "Hedef nesnenin güvenlik sekmesinden bu ACE'yi kaldırın; tam denetimi yalnızca Katman 0 yöneticilerine bırakın."),
        new(EdgeKind.GenericWrite, "Öznitelik yazma (GenericWrite)", "T1098",
            "Nesnenin özniteliklerini yazabilir (ör. SPN, oturum açma betiği, yetki devri ayarları); bu, hedef hesabın denetiminin ele geçirilmesine yol açabilir.",
            "GenericWrite / tüm özelliklere yazma iznini kaldırın; gerekiyorsa yalnızca belirli özniteliklere yazma izni verin."),
        new(EdgeKind.WriteDacl, "İzin listesini değiştirme (WriteDacl)", "T1222",
            "Nesnenin izin listesini (DACL) değiştirebilir; yani kendine istediği hakkı, tam denetim dahil, verebilir.",
            "WriteDacl iznini kaldırın; izin yönetimini yalnızca Katman 0 yöneticilerine bırakın."),
        new(EdgeKind.WriteOwner, "Sahip değiştirme (WriteOwner)", "T1222",
            "Nesnenin sahibini değiştirebilir; sahip izinleri her zaman değiştirebildiği için bu, tam denetime dönüşebilir.",
            "WriteOwner iznini kaldırın ve nesnenin sahibini Domain Admins olarak düzeltin."),
        new(EdgeKind.AllExtendedRights, "Tüm genişletilmiş haklar", "T1098",
            "Parola sıfırlama da dahil tüm genişletilmiş hakları içerir; bu hak, hedef hesabın parolasını sıfırlamasına izin verir.",
            "\"Tüm genişletilmiş haklar\" iznini kaldırın; yalnızca gereken tekil hakkı ve yalnızca gereken gruba verin."),
        new(EdgeKind.ForceChangePassword, "Parola sıfırlama", "T1098",
            "Bu hak, mevcut parolayı bilmeden bu hesabın parolasını sıfırlamasına izin verir.",
            "Parola sıfırlama yetkisini ayrıcalıklı hesaplar üzerinde kaldırın; yardım masası yetkilerini ayrıcalıksız OU'larla sınırlayın."),
        new(EdgeKind.AddMember, "Üye ekleme", "T1098.007",
            "Bu gruba üye ekleyebilir; kendini ekleyerek grubun tüm yetkilerini alabilir.",
            "\"member\" özniteliğine yazma / kendini ekleme iznini kaldırın; ayrıcalıklı grupların yönetimini Katman 0 ile sınırlayın."),
        new(EdgeKind.Owns, "Sahibi", "T1222",
            "Nesnenin sahibidir; sahip, nesnenin izin listesini her zaman değiştirebilir.",
            "Nesnenin sahibini Domain Admins (veya ilgili yönetici grubu) olarak değiştirin."),
        new(EdgeKind.DCSync, "Çoğaltma hakları (DCSync)", "T1003.006",
            "Etki alanı çoğaltma hakları: bu hesap, DC gibi davranıp tüm hesapların parola özetlerinin çoğaltılmasını isteyebilir.",
            "Etki alanı kökündeki \"Replicating Directory Changes (All)\" haklarını DC'ler dışındaki hesaplardan kaldırın."),
        new(EdgeKind.GpoEdit, "GPO düzenleme", "T1484.001",
            "Bu Grup İlkesi nesnesini düzenleyebilir; GPO'nun uygulandığı tüm bilgisayar ve kullanıcılarda ayar/kod dağıtılabilir.",
            "GPO'nun Temsilci Seçme (Delegation) sekmesinden düzenleme iznini kaldırın; bağlı olduğu kapsam kadar koruyun."),
        new(EdgeKind.GpLink, "GPO bağlantısı", "T1484.001",
            "Bu GPO, bağlı olduğu OU'daki (ve alt OU'lardaki) nesnelere uygulanır; GPO'yu düzenleyebilen herkes bu nesneleri etkiler.",
            "Ayrıcalıklı nesneleri, ayrıcalıksız kişilerce düzenlenebilen GPO'ların bağlı olduğu OU'lardan çıkarın."),
        new(EdgeKind.Contains, "Kapsar", "—",
            "OU, alt nesnelerini kapsar; OU'ya bağlı GPO'lar ve devralınabilir izinler alt nesnelere geçer.",
            "Ayrıcalıklı hesap/bilgisayarları ayrı, sıkı korunan bir OU'ya taşıyın; OU üzerindeki devralınan izinleri gözden geçirin."),
        new(EdgeKind.AllowedToDelegate, "Kısıtlı yetki devri", "T1558",
            "Bu hesap, hedef bilgisayardaki hizmete herhangi bir kullanıcı adına kimlik doğrulayabilir (msDS-AllowedToDelegateTo).",
            "Gereksiz kısıtlı yetki devrini kaldırın; ayrıcalıklı hesapları \"Hesap hassastır ve devredilemez\" yapın veya Protected Users'a ekleyin."),
        new(EdgeKind.AllowedToAct, "Kaynak tabanlı yetki devri (RBCD)", "T1558",
            "Hedef bilgisayar bu ilkeye, kendisine herhangi bir kullanıcı adına erişme izni vermiş (msDS-AllowedToActOnBehalfOfOtherIdentity).",
            "Hedef bilgisayarın msDS-AllowedToActOnBehalfOfOtherIdentity özniteliğini temizleyin; MachineAccountQuota'yı 0 yapın."),
        new(EdgeKind.UnconstrainedDelegation, "Kısıtsız yetki devri", "T1558",
            "Kısıtsız yetki devri: bu sunucuya bağlanan ayrıcalıklı hesapların Kerberos biletleri sunucuda kalır; sunucunun ele geçirilmesi etki alanının ele geçirilmesine yol açabilir.",
            "TRUSTED_FOR_DELEGATION bayrağını kaldırın (kısıtlı yetki devrine geçin); ayrıcalıklı hesapları Protected Users'a ekleyin."),
        new(EdgeKind.AdminSdHolder, "AdminSDHolder yayılımı", "T1098",
            "AdminSDHolder üzerindeki izinler SDProp tarafından yaklaşık 60 dakikada bir tüm korunan ayrıcalıklı gruplara kopyalanır.",
            "CN=AdminSDHolder,CN=System üzerindeki standart dışı ACE'leri kaldırın."),
    }.ToDictionary(e => e.Kind);

    public static EdgeInfo Get(EdgeKind k) => Map[k];
    public static IReadOnlyCollection<EdgeInfo> All => Map.Values;
}

/// <summary>nTSecurityDescriptor içinden saldırı yolu kenarlarını çıkarır (yalnızca okuma/çözümleme).</summary>
public static class AceMapper
{
    public static readonly Guid ForceChangePassword = new("00299570-246d-11d0-a768-00aa006e0529");
    public static readonly Guid GetChanges = new("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2");
    public static readonly Guid GetChangesAll = new("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2");
    public static readonly Guid MemberAttribute = new("bf9679c0-0de6-11d0-a285-00aa003049e2");
    public static readonly Guid UserClass = new("bf967aba-0de6-11d0-a285-00aa003049e2");
    public static readonly Guid GroupClass = new("bf967a9c-0de6-11d0-a285-00aa003049e2");
    public static readonly Guid ComputerClass = new("bf967a86-0de6-11d0-a285-00aa003049e2");

    private const int GenericAllFull = 0xF01FF;
    private const int GenericAllBit = 0x10000000;
    private const int GenericWriteBit = 0x40000000;
    private const int WriteProperty = 0x20;
    private const int Self = 0x8;
    private const int ExtendedRight = 0x100;
    private const int WriteDacl = 0x40000;
    private const int WriteOwner = 0x80000;

    public static IEnumerable<RawEdge> FromBytes(byte[] sd, string targetId, NodeKind targetKind) =>
        FromDescriptor(new RawSecurityDescriptor(sd, 0), targetId, targetKind);

    public static IEnumerable<RawEdge> FromSddl(string sddl, string targetId, NodeKind targetKind) =>
        FromDescriptor(new RawSecurityDescriptor(sddl), targetId, targetKind);

    public static List<RawEdge> FromDescriptor(RawSecurityDescriptor sd, string targetId, NodeKind targetKind)
    {
        var found = new Dictionary<string, HashSet<EdgeKind>>(StringComparer.OrdinalIgnoreCase);
        var getChanges = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var getChangesAll = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(string sid, EdgeKind k)
        {
            if (WellKnown.IgnoredTrustees.Contains(sid) || sid.Equals(targetId, StringComparison.OrdinalIgnoreCase)) return;
            if (!found.TryGetValue(sid, out var set)) found[sid] = set = [];
            set.Add(k);
        }

        if (sd.Owner != null) Add(sd.Owner.Value, EdgeKind.Owns);

        if (sd.DiscretionaryAcl != null)
        {
            foreach (var ace in sd.DiscretionaryAcl)
            {
                if ((ace.AceFlags & AceFlags.InheritOnly) != 0) continue;
                int mask;
                Guid? objType = null;
                string sid;
                switch (ace)
                {
                    case CommonAce ca when ca.AceQualifier == AceQualifier.AccessAllowed:
                        mask = ca.AccessMask;
                        sid = ca.SecurityIdentifier.Value;
                        break;
                    case ObjectAce oa when oa.AceQualifier == AceQualifier.AccessAllowed:
                        mask = oa.AccessMask;
                        sid = oa.SecurityIdentifier.Value;
                        if ((oa.ObjectAceFlags & ObjectAceFlags.ObjectAceTypePresent) != 0) objType = oa.ObjectAceType;
                        if ((oa.ObjectAceFlags & ObjectAceFlags.InheritedObjectAceTypePresent) != 0 && !AppliesTo(oa.InheritedObjectAceType, targetKind))
                            continue;
                        break;
                    default:
                        continue; // Reddetme ACE'leri değerlendirilmez (bkz. sınırlamalar).
                }

                if (objType == null && ((mask & GenericAllBit) != 0 || (mask & GenericAllFull) == GenericAllFull))
                {
                    Add(sid, EdgeKind.GenericAll);
                    continue;
                }
                if ((mask & WriteDacl) != 0) Add(sid, EdgeKind.WriteDacl);
                if ((mask & WriteOwner) != 0) Add(sid, EdgeKind.WriteOwner);
                if (objType == null)
                {
                    if ((mask & (GenericWriteBit | WriteProperty)) != 0) Add(sid, EdgeKind.GenericWrite);
                    if ((mask & ExtendedRight) != 0) Add(sid, EdgeKind.AllExtendedRights);
                }
                else
                {
                    var g = objType.Value;
                    if ((mask & ExtendedRight) != 0)
                    {
                        if (g == ForceChangePassword && targetKind is NodeKind.User or NodeKind.Computer) Add(sid, EdgeKind.ForceChangePassword);
                        else if (g == GetChanges) getChanges.Add(sid);
                        else if (g == GetChangesAll) getChangesAll.Add(sid);
                    }
                    if ((mask & (WriteProperty | Self)) != 0 && g == MemberAttribute && targetKind == NodeKind.Group) Add(sid, EdgeKind.AddMember);
                }
            }
        }

        if (targetKind == NodeKind.Domain)
            foreach (var sid in getChanges.Intersect(getChangesAll, StringComparer.OrdinalIgnoreCase)) Add(sid, EdgeKind.DCSync);

        var edges = new List<RawEdge>();
        foreach (var (sid, kinds) in found)
        {
            // Tam denetim diğer tüm hakları kapsar; tekrarlı kenarlar gürültü yaratır.
            IEnumerable<EdgeKind> ks = kinds.Contains(EdgeKind.GenericAll) ? kinds.Where(k => k is EdgeKind.GenericAll or EdgeKind.Owns or EdgeKind.DCSync) : kinds;
            foreach (var k in ks.Distinct())
            {
                var kind = targetKind == NodeKind.Gpo && k is EdgeKind.GenericAll or EdgeKind.GenericWrite ? EdgeKind.GpoEdit : k;
                if (kind == EdgeKind.AllExtendedRights && targetKind is not (NodeKind.User or NodeKind.Computer or NodeKind.Domain)) continue;
                edges.Add(new RawEdge(sid, targetId, kind));
            }
        }
        return edges.Distinct().ToList();
    }

    private static bool AppliesTo(Guid inheritedObjectType, NodeKind kind) => kind switch
    {
        NodeKind.User => inheritedObjectType == UserClass,
        NodeKind.Computer => inheritedObjectType == ComputerClass || inheritedObjectType == UserClass,
        NodeKind.Group => inheritedObjectType == GroupClass,
        _ => false,
    };

    /// <summary>msDS-AllowedToActOnBehalfOfOtherIdentity tanımlayıcısındaki izinli SID'ler.</summary>
    public static IEnumerable<string> AllowedSids(byte[] sd)
    {
        var raw = new RawSecurityDescriptor(sd, 0);
        if (raw.DiscretionaryAcl == null) yield break;
        foreach (var ace in raw.DiscretionaryAcl)
            if (ace is KnownAce k && k.AceType is AceType.AccessAllowed or AceType.AccessAllowedObject)
                yield return k.SecurityIdentifier.Value;
    }
}
