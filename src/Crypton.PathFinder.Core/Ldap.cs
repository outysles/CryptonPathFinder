using System.DirectoryServices.Protocols;
using System.Net;
using System.Security;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace Crypton.PathFinder.Core;

public sealed class LdapOptions
{
    /// <summary>DC adı veya etki alanı DNS adı. Boşsa oturum açmış kullanıcının etki alanı kullanılır.</summary>
    public string? Server { get; init; }
    public bool UseLdaps { get; init; }
    /// <summary>Boşsa oturum açmış kullanıcının kimliği (tümleşik kimlik doğrulama) kullanılır.</summary>
    public string? UserName { get; init; }
    /// <summary>Yalnızca bellekte tutulur, hiçbir yere yazılmaz. Sahibi çağırandır.</summary>
    public SecureString? Password { get; init; }
    public TimeSpan Timeout { get; init; } = TimeSpan.FromMinutes(2);
    public int PageSize { get; init; } = 500;
    /// <summary>Bellek ve süre sınırı: bu kadar nesneden sonra okuma durur ve uyarı eklenir.</summary>
    public int MaxObjects { get; init; } = 400_000;
}

/// <summary>
/// System.DirectoryServices.Protocols ile salt okunur LDAP toplayıcı. Yalnızca SearchRequest gönderir;
/// değiştirme/ekleme/silme isteği, bilet isteği veya kimlik bilgisi okuma yoktur. Negotiate + imzalama/şifreleme kullanır.
/// </summary>
public sealed class LdapCollector : IDirectorySource
{
    private const string InChain = "1.2.840.113556.1.4.1941";
    private static readonly string[] Attrs =
    [
        "objectSid", "sAMAccountName", "name", "displayName", "objectClass", "userAccountControl", "adminCount",
        "servicePrincipalName", "memberOf", "primaryGroupID", "msDS-AllowedToDelegateTo",
        "msDS-AllowedToActOnBehalfOfOtherIdentity", "gPLink", "nTSecurityDescriptor", "dNSHostName",
    ];

    private readonly LdapOptions _o;
    public LdapCollector(LdapOptions options) => _o = options;

    public Task<DirectoryData> LoadAsync(IProgress<string>? progress, CancellationToken ct) => Task.Run(() => Load(progress, ct), ct);

    private LdapConnection Connect()
    {
        var server = string.IsNullOrWhiteSpace(_o.Server) ? null : _o.Server.Trim();
        var id = new LdapDirectoryIdentifier(server, _o.UseLdaps ? 636 : 389, false, false);
        NetworkCredential? cred = null;
        if (!string.IsNullOrWhiteSpace(_o.UserName))
        {
            var (domain, user) = SplitUser(_o.UserName.Trim());
            cred = new NetworkCredential(user, _o.Password ?? new SecureString(), domain);
        }
        var c = cred == null ? new LdapConnection(id) : new LdapConnection(id, cred);
        c.AuthType = AuthType.Negotiate;
        c.Timeout = _o.Timeout;
        c.SessionOptions.ProtocolVersion = 3;
        c.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
        if (_o.UseLdaps) c.SessionOptions.SecureSocketLayer = true;
        else
        {
            c.SessionOptions.Signing = true;
            c.SessionOptions.Sealing = true;
        }
        c.Bind();
        return c;
    }

    internal static (string domain, string user) SplitUser(string s)
    {
        var i = s.IndexOf('\\');
        return i > 0 ? (s[..i], s[(i + 1)..]) : ("", s);
    }

    private sealed class Pending
    {
        public required string Id;
        public required NodeKind Kind;
        public string[] MemberOf = [];
        public int? PrimaryGroup;
        public string[] DelegateTo = [];
        public byte[]? Rbcd;
        public string? GpLink;
        public string? Dn;
    }

    private DirectoryData Load(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.Report("Etki alanı denetleyicisine bağlanılıyor…");
        using var c = Connect();
        var root = SearchOne(c, "", "(objectClass=*)", SearchScope.Base, "defaultNamingContext", "dnsHostName")
                   ?? throw new InvalidOperationException("RootDSE okunamadı.");
        var nc = Str(root, "defaultNamingContext") ?? throw new InvalidOperationException("defaultNamingContext bulunamadı.");
        var domainName = DnToDns(nc);
        var warnings = new List<string>();
        var nodes = new List<DirNode>();
        var edges = new List<RawEdge>();
        var pending = new List<Pending>();
        var dnToId = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var hostToId = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? domainId = null;

        progress?.Report("Nesneler ve izinler okunuyor (sayfalı arama)…");
        const string filter = "(|(objectClass=user)(objectClass=group)(objectClass=organizationalUnit)(objectClass=groupPolicyContainer)(objectClass=domainDNS))";
        var objects = Paged(c, nc, filter, Attrs, withSd: true)
            .Concat(Paged(c, "CN=AdminSDHolder,CN=System," + nc, "(objectClass=*)", Attrs, withSd: true, SearchScope.Base));
        var count = 0;
        foreach (var e in objects)
        {
            ct.ThrowIfCancellationRequested();
            if (++count > _o.MaxObjects)
            {
                warnings.Add($"Nesne sınırına ({_o.MaxObjects}) ulaşıldı; kalan nesneler okunmadı, sonuçlar eksik olabilir.");
                break;
            }
            if (count % 2000 == 0) progress?.Report($"Nesneler okunuyor… {count}");
            var classes = Strs(e, "objectClass");
            bool Is(string cls) => classes.Any(x => x.Equals(cls, StringComparison.OrdinalIgnoreCase));
            var kind = Is("computer") ? NodeKind.Computer : Is("user") ? NodeKind.User : Is("group") ? NodeKind.Group
                : Is("groupPolicyContainer") ? NodeKind.Gpo : Is("organizationalUnit") ? NodeKind.Ou : Is("domainDNS") ? NodeKind.Domain : NodeKind.Container;
            var sidBytes = Bytes(e, "objectSid");
            var id = sidBytes != null ? new SecurityIdentifier(sidBytes, 0).Value : e.DistinguishedName.ToUpperInvariant();
            var uac = Int(e, "userAccountControl") ?? 0;
            var name = kind switch
            {
                NodeKind.Gpo => Str(e, "displayName") ?? Str(e, "name") ?? e.DistinguishedName,
                NodeKind.Domain => domainName,
                NodeKind.Ou or NodeKind.Container => Str(e, "name") ?? e.DistinguishedName,
                _ => Str(e, "sAMAccountName") ?? Str(e, "name") ?? e.DistinguishedName,
            };
            var node = new DirNode
            {
                Id = id, Name = name, Kind = kind, Dn = e.DistinguishedName,
                Enabled = (uac & 0x2) == 0,
                AdminCount = Int(e, "adminCount"),
                Spns = Strs(e, "servicePrincipalName"),
                DontRequirePreauth = (uac & 0x400000) != 0,
                TrustedForDelegation = (uac & 0x80000) != 0,
                IsDomainController = kind == NodeKind.Computer && ((uac & 0x2000) != 0 || Int(e, "primaryGroupID") == 516),
                SensitiveNoDelegation = (uac & 0x100000) != 0,
            };
            nodes.Add(node);
            dnToId[e.DistinguishedName] = id;
            if (kind == NodeKind.Domain && e.DistinguishedName.Equals(nc, StringComparison.OrdinalIgnoreCase)) domainId = id;
            if (kind == NodeKind.Computer)
            {
                if (Str(e, "dNSHostName") is { } h) hostToId[h] = id;
                hostToId[name.TrimEnd('$')] = id;
            }
            if (Bytes(e, "nTSecurityDescriptor") is { } sd)
            {
                try { edges.AddRange(AceMapper.FromBytes(sd, id, kind)); }
                catch (Exception ex) when (ex is ArgumentException or FormatException) { warnings.Add($"Güvenlik tanımlayıcısı çözümlenemedi: {name}"); }
            }
            pending.Add(new Pending
            {
                Id = id, Kind = kind, Dn = e.DistinguishedName,
                MemberOf = Strs(e, "memberOf"), PrimaryGroup = Int(e, "primaryGroupID"),
                DelegateTo = Strs(e, "msDS-AllowedToDelegateTo"), Rbcd = Bytes(e, "msDS-AllowedToActOnBehalfOfOtherIdentity"),
                GpLink = Str(e, "gPLink"),
            });
        }

        progress?.Report("Üyelikler, GPO bağlantıları ve yetki devri ilişkilendiriliyor…");
        var domainSidPrefix = domainId;
        var ouIds = nodes.Where(n => n.Kind == NodeKind.Ou).Select(n => n.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var p in pending)
        {
            ct.ThrowIfCancellationRequested();
            foreach (var g in p.MemberOf)
                if (dnToId.TryGetValue(g, out var gid)) edges.Add(new RawEdge(p.Id, gid, EdgeKind.MemberOf));
            if (p.PrimaryGroup is { } pg && domainSidPrefix != null) edges.Add(new RawEdge(p.Id, $"{domainSidPrefix}-{pg}", EdgeKind.MemberOf, "birincil grup"));
            foreach (var spn in p.DelegateTo)
                if (SpnHost(spn) is { } host && (hostToId.TryGetValue(host, out var tid) || hostToId.TryGetValue(host.Split('.')[0], out tid)))
                    edges.Add(new RawEdge(p.Id, tid, EdgeKind.AllowedToDelegate, spn));
            if (p.Rbcd != null)
            {
                try { foreach (var sid in AceMapper.AllowedSids(p.Rbcd)) edges.Add(new RawEdge(sid, p.Id, EdgeKind.AllowedToAct)); }
                catch (ArgumentException) { }
            }
            if (p.GpLink != null)
                foreach (var gpoDn in ParseGpLinks(p.GpLink))
                    if (dnToId.TryGetValue(gpoDn, out var gpoId)) edges.Add(new RawEdge(gpoId, p.Id, EdgeKind.GpLink));
            if (p.Dn != null && ParentDn(p.Dn) is { } parent && dnToId.TryGetValue(parent, out var parentId) && ouIds.Contains(parentId))
                edges.Add(new RawEdge(parentId, p.Id, EdgeKind.Contains));
        }
        if (domainId != null)
            foreach (var n in nodes.Where(n => n.TrustedForDelegation && !n.IsDomainController && n.Enabled))
                edges.Add(new RawEdge(n.Id, domainId, EdgeKind.UnconstrainedDelegation));
        else warnings.Add("Etki alanı nesnesi okunamadı; DCSync ve kısıtsız yetki devri kenarları eksik olabilir.");

        if (domainId != null && nodes.FirstOrDefault(n => n.Id == domainId + "-525") is { Dn: { } puDn })
        {
            progress?.Report("Protected Users (iç içe) çözümleniyor…");
            var pu = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var m in Paged(c, nc, $"(memberOf:{InChain}:={Escape(puDn)})", ["objectSid"], withSd: false))
                if (Bytes(m, "objectSid") is { } b) pu.Add(new SecurityIdentifier(b, 0).Value);
            foreach (var n in nodes) n.InProtectedUsers = pu.Contains(n.Id);
        }

        progress?.Report($"Okuma tamamlandı: {nodes.Count} nesne, {edges.Count} ilişki.");
        return new DirectoryData { DomainName = domainName, Server = Str(root, "dnsHostName"), Nodes = nodes, Edges = edges, Warnings = warnings };
    }

    internal static IEnumerable<string> ParseGpLinks(string gpLink)
    {
        foreach (Match m in Regex.Matches(gpLink, @"\[LDAP://([^;\]]+);(\d+)\]", RegexOptions.IgnoreCase))
        {
            if (!int.TryParse(m.Groups[2].Value, out var flags) || (flags & 1) != 0) continue; // 1 = bağlantı devre dışı
            yield return m.Groups[1].Value;
        }
    }

    internal static string? SpnHost(string spn)
    {
        var i = spn.IndexOf('/');
        if (i < 0) return null;
        var host = spn[(i + 1)..];
        var j = host.IndexOfAny([':', '/']);
        return j >= 0 ? host[..j] : host;
    }

    internal static string? ParentDn(string dn)
    {
        for (var i = 0; i < dn.Length; i++)
        {
            if (dn[i] == '\\') { i++; continue; }
            if (dn[i] == ',') return dn[(i + 1)..];
        }
        return null;
    }

    private SearchResultEntry? SearchOne(LdapConnection c, string baseDn, string filter, SearchScope scope, params string[] attrs)
    {
        var resp = (SearchResponse)c.SendRequest(new SearchRequest(baseDn, filter, scope, attrs), _o.Timeout);
        return resp.Entries.Count > 0 ? resp.Entries[0] : null;
    }

    private IEnumerable<SearchResultEntry> Paged(LdapConnection c, string baseDn, string filter, string[] attrs, bool withSd, SearchScope scope = SearchScope.Subtree)
    {
        var req = new SearchRequest(baseDn, filter, scope, attrs);
        // Sahip + DACL; SACL istenmez (yönetici hakkı gerektirmez).
        if (withSd) req.Controls.Add(new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Owner | System.DirectoryServices.Protocols.SecurityMasks.Dacl));
        var page = new PageResultRequestControl(_o.PageSize);
        req.Controls.Add(page);
        while (true)
        {
            SearchResponse resp;
            try { resp = (SearchResponse)c.SendRequest(req, _o.Timeout); }
            catch (DirectoryOperationException) when (scope == SearchScope.Base) { yield break; }
            foreach (SearchResultEntry e in resp.Entries) yield return e;
            var cookie = resp.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie;
            if (cookie == null || cookie.Length == 0) yield break;
            page.Cookie = cookie;
        }
    }

    private static DirectoryAttribute? Attr(SearchResultEntry e, string name)
    {
        foreach (string n in e.Attributes.AttributeNames)
            if (string.Equals(n, name, StringComparison.OrdinalIgnoreCase)) return e.Attributes[n];
        return null;
    }

    private static string[] Strs(SearchResultEntry e, string name) =>
        Attr(e, name)?.GetValues(typeof(string)).Cast<string>().ToArray() ?? [];

    private static string? Str(SearchResultEntry e, string name) => Strs(e, name).FirstOrDefault();

    private static byte[]? Bytes(SearchResultEntry e, string name) =>
        Attr(e, name)?.GetValues(typeof(byte[])).Cast<byte[]>().FirstOrDefault();

    private static int? Int(SearchResultEntry e, string name) => int.TryParse(Str(e, name), out var v) ? v : null;

    /// <summary>RFC 4515 filtre değeri kaçışı.</summary>
    public static string Escape(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
            sb.Append(ch switch { '\\' => @"\5c", '*' => @"\2a", '(' => @"\28", ')' => @"\29", '\0' => @"\00", _ => ch.ToString() });
        return sb.ToString();
    }

    public static string DnToDns(string dn) => string.Join('.', dn.Split(',')
        .Select(p => p.Trim()).Where(p => p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)).Select(p => p[3..]));
}

public static class AdErrors
{
    /// <summary>Bağlantı/okuma hatalarını kullanıcıya gösterilecek Türkçe iletiye çevirir (kimlik bilgisi içermez).</summary>
    public static string ToTurkish(Exception ex)
    {
        if (ex is AggregateException { InnerException: { } inner }) ex = inner;
        return ex switch
        {
            LdapException { ErrorCode: 81 } =>
                "Etki alanı denetleyicisine ulaşılamadı. Bu bilgisayar bir etki alanına katılmamış olabilir veya DC adı/ağ bağlantısı hatalı. " +
                "\"Belirli DC/etki alanı\" seçeneğiyle bir sunucu adı veya IP adresi girin.",
            LdapException { ErrorCode: 49 } => "Kimlik bilgileri reddedildi (kullanıcı adı veya parola hatalı).",
            LdapException { ErrorCode: 85 } => "LDAP isteği zaman aşımına uğradı.",
            LdapException { ErrorCode: 8 } => "Sunucu daha güçlü kimlik doğrulama (imzalama) istiyor. LDAPS seçeneğini deneyin.",
            LdapException l => $"LDAP hatası ({l.ErrorCode}): {l.Message}",
            DirectoryOperationException d => "Dizin işlemi başarısız: " + d.Message,
            OperationCanceledException => "Analiz iptal edildi.",
            UnauthorizedAccessException => "Erişim reddedildi.",
            IOException io => "Dosya işlemi başarısız: " + io.Message,
            _ => ex.Message,
        };
    }
}
