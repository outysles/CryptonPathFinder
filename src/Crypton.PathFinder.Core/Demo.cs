namespace Crypton.PathFinder.Core;

/// <summary>Ekran görüntüleri ve testler için SENTETİK dizin verisi. Gerçek bir etki alanıyla ilgisi yoktur.</summary>
public sealed class DemoDirectorySource : IDirectorySource
{
    public const string DomainSid = "S-1-5-21-1000-2000-3000";
    public static string Sid(int rid) => $"{DomainSid}-{rid}";

    public Task<DirectoryData> LoadAsync(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.Report("Demo verisi yükleniyor (sentetik)…");
        return Task.FromResult(Create());
    }

    public static DirectoryData Create()
    {
        const string nc = "DC=crypton-demo,DC=local";
        var nodes = new List<DirNode>();
        var edges = new List<RawEdge>();
        DirNode N(string id, string name, NodeKind kind, string ou = "CN=Users", int? adminCount = null, string[]? spns = null,
            bool preauth = false, bool unconstrained = false, bool dc = false, bool enabled = true)
        {
            var n = new DirNode
            {
                Id = id, Name = name, Kind = kind, Dn = $"CN={name},{ou},{nc}", AdminCount = adminCount, Spns = spns ?? [],
                DontRequirePreauth = preauth, TrustedForDelegation = unconstrained || dc, IsDomainController = dc, Enabled = enabled,
            };
            nodes.Add(n);
            return n;
        }
        void E(string from, string to, EdgeKind k, string? detail = null) => edges.Add(new RawEdge(from, to, k, detail));
        void Member(string member, string group) => E(member, group, EdgeKind.MemberOf);

        // Etki alanı, kapsayıcılar
        N(DomainSid, "crypton-demo.local", NodeKind.Domain);
        N("CN=ADMINSDHOLDER,CN=SYSTEM," + nc.ToUpperInvariant(), "AdminSDHolder", NodeKind.Container, "CN=System");
        const string ouSrv = "OU=SERVERS,DC=CRYPTON-DEMO,DC=LOCAL";
        const string ouWs = "OU=WORKSTATIONS,DC=CRYPTON-DEMO,DC=LOCAL";
        nodes.Add(new DirNode { Id = ouSrv, Name = "Servers", Kind = NodeKind.Ou, Dn = "OU=Servers," + nc });
        nodes.Add(new DirNode { Id = ouWs, Name = "Workstations", Kind = NodeKind.Ou, Dn = "OU=Workstations," + nc });
        const string gpoBase = "CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=POLICIES,CN=SYSTEM,DC=CRYPTON-DEMO,DC=LOCAL";
        const string gpoSrv = "CN={9B2F6A10-3C4D-4E5F-8A9B-1C2D3E4F5A6B},CN=POLICIES,CN=SYSTEM,DC=CRYPTON-DEMO,DC=LOCAL";
        nodes.Add(new DirNode { Id = gpoBase, Name = "İş İstasyonu Temel Ayarları", Kind = NodeKind.Gpo });
        nodes.Add(new DirNode { Id = gpoSrv, Name = "Sunucu Sertleştirme", Kind = NodeKind.Gpo });

        // Yerleşik / ayrıcalıklı gruplar
        N(Sid(512), "Domain Admins", NodeKind.Group, adminCount: 1);
        N(Sid(519), "Enterprise Admins", NodeKind.Group, adminCount: 1);
        N(Sid(518), "Schema Admins", NodeKind.Group, adminCount: 1);
        N(Sid(516), "Domain Controllers", NodeKind.Group, adminCount: 1);
        N(Sid(513), "Domain Users", NodeKind.Group);
        N(Sid(515), "Domain Computers", NodeKind.Group);
        N(Sid(525), "Protected Users", NodeKind.Group);
        N("S-1-5-32-544", "Administrators", NodeKind.Group, "CN=Builtin", 1);
        N("S-1-5-32-551", "Backup Operators", NodeKind.Group, "CN=Builtin", 1);
        N("S-1-5-32-548", "Account Operators", NodeKind.Group, "CN=Builtin", 1);
        N(Sid(1101), "DnsAdmins", NodeKind.Group);

        // Kuruma özgü gruplar
        N(Sid(1110), "IT Admins", NodeKind.Group, adminCount: 1);
        N(Sid(1111), "Helpdesk", NodeKind.Group);
        N(Sid(1112), "SQL Admins", NodeKind.Group);
        N(Sid(1113), "Server Admins", NodeKind.Group);
        N(Sid(1114), "Proje-A", NodeKind.Group);
        N(Sid(1115), "Proje-B", NodeKind.Group);

        // Kullanıcılar
        N(Sid(500), "Administrator", NodeKind.User, adminCount: 1);
        N(Sid(502), "krbtgt", NodeKind.User, enabled: false, spns: ["kadmin/changepw"]);
        N(Sid(1201), "it.admin", NodeKind.User, adminCount: 1);
        N(Sid(1202), "bob", NodeKind.User);
        N(Sid(1203), "carol", NodeKind.User);
        N(Sid(1204), "dave", NodeKind.User);
        N(Sid(1205), "eve", NodeKind.User);
        N(Sid(1206), "frank", NodeKind.User);
        N(Sid(1207), "svc_sql", NodeKind.User, spns: ["MSSQLSvc/srv-sql01.crypton-demo.local:1433"]);
        N(Sid(1208), "svc_backup", NodeKind.User, preauth: true);
        N(Sid(1209), "eski.yonetici", NodeKind.User, adminCount: 1, enabled: false);

        // Bilgisayarlar
        N(Sid(1000), "DC01$", NodeKind.Computer, "OU=Domain Controllers", dc: true);
        N(Sid(1301), "SRV-APP01$", NodeKind.Computer, "OU=Servers");
        N(Sid(1302), "SRV-FILE01$", NodeKind.Computer, "OU=Servers", unconstrained: true);
        N(Sid(1303), "WS-042$", NodeKind.Computer, "OU=Workstations");
        N(Sid(1304), "SRV-SQL01$", NodeKind.Computer, "OU=Servers");

        // Üyelikler
        Member(Sid(500), Sid(512));
        Member(Sid(512), "S-1-5-32-544");
        Member(Sid(519), "S-1-5-32-544");
        Member(Sid(1110), Sid(512));          // iç içe: IT Admins ⊂ Domain Admins
        Member(Sid(1201), Sid(1110));
        Member(Sid(500), Sid(525));
        Member(Sid(1000), Sid(516));
        Member(Sid(1202), Sid(1111));
        Member(Sid(1207), Sid(1112));
        Member(Sid(1114), Sid(1115));          // döngü: Proje-A ⊂ Proje-B ⊂ Proje-A
        Member(Sid(1115), Sid(1114));
        Member(Sid(1205), Sid(1114));
        foreach (var rid in new[] { 1201, 1202, 1203, 1204, 1205, 1206, 1207, 1208, 1209, 500 }) Member(Sid(rid), Sid(513));
        foreach (var rid in new[] { 1301, 1302, 1303, 1304 }) Member(Sid(rid), Sid(515));

        // Yol 1: Helpdesk, IT Admins üyesinin parolasını sıfırlayabiliyor → Domain Admins
        E(Sid(1111), Sid(1201), EdgeKind.ForceChangePassword);
        // Yol 2: Kerberoast edilebilir svc_sql → SQL Admins → Backup Operators üzerinde tam denetim
        E(Sid(1112), "S-1-5-32-551", EdgeKind.GenericAll);
        // Yol 3: carol, AdminSDHolder'ın DACL'ını değiştirebiliyor
        E(Sid(1203), "CN=ADMINSDHOLDER,CN=SYSTEM," + nc.ToUpperInvariant(), EdgeKind.WriteDacl);
        // Yol 4: Domain Users bir GPO'yu düzenleyebiliyor → Servers OU → SRV-APP01 → DC01'e kısıtlı yetki devri
        E(Sid(513), gpoSrv, EdgeKind.GpoEdit);
        E(gpoSrv, ouSrv, EdgeKind.GpLink);
        E(gpoBase, ouWs, EdgeKind.GpLink);
        foreach (var rid in new[] { 1301, 1302, 1304 }) E(ouSrv, Sid(rid), EdgeKind.Contains);
        E(ouWs, Sid(1303), EdgeKind.Contains);
        E(Sid(1301), Sid(1000), EdgeKind.AllowedToDelegate, "cifs/dc01.crypton-demo.local");
        // Yol 5: WS-042, SRV-APP01'e RBCD ile erişebiliyor
        E(Sid(1303), Sid(1301), EdgeKind.AllowedToAct);
        // Yol 6: Authenticated Users, Server Admins'e üye ekleyebiliyor → SRV-FILE01 (kısıtsız) → etki alanı
        E(WellKnown.AuthenticatedUsers, Sid(1113), EdgeKind.AddMember);
        E(Sid(1113), Sid(1302), EdgeKind.GenericAll);
        E(Sid(1302), DomainSid, EdgeKind.UnconstrainedDelegation);
        // Yol 7: dave, AS-REP edilebilir svc_backup'ın sahibi; svc_backup DCSync hakkına sahip
        E(Sid(1204), Sid(1208), EdgeKind.Owns);
        E(Sid(1208), DomainSid, EdgeKind.DCSync);
        // Yol 8: frank, DnsAdmins üzerinde GenericWrite
        E(Sid(1206), Sid(1101), EdgeKind.GenericWrite);
        // Yönetici kaynaklı (gürültü değil, beklenen) kenarlar
        E(Sid(512), DomainSid, EdgeKind.GenericAll);
        E("S-1-5-32-544", DomainSid, EdgeKind.DCSync);
        E(Sid(1000), DomainSid, EdgeKind.DCSync);
        nodes.First(n => n.Id == Sid(500)).InProtectedUsers = true;

        return new DirectoryData
        {
            DomainName = "crypton-demo.local (DEMO)", Server = "dc01.crypton-demo.local", IsDemo = true,
            Nodes = nodes, Edges = edges, CollectedUtc = new DateTime(2026, 12, 1, 9, 0, 0, DateTimeKind.Utc),
            Warnings = ["Bu veri sentetiktir (demo); gerçek bir etki alanından toplanmamıştır."],
        };
    }
}
