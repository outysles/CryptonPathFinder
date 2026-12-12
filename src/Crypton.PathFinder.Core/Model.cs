namespace Crypton.PathFinder.Core;

public enum NodeKind { User, Group, Computer, Gpo, Ou, Domain, Container }

public enum Severity { Kritik, Yüksek, Orta }

/// <summary>Dizindeki bir nesne (ilke veya hedef). Id: objectSid varsa SID, yoksa büyük harfli DN.</summary>
public sealed class DirNode
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public NodeKind Kind { get; init; }
    public string? Dn { get; init; }
    public bool Enabled { get; init; } = true;
    public int? AdminCount { get; init; }
    public string[] Spns { get; init; } = [];
    public bool DontRequirePreauth { get; init; }
    public bool TrustedForDelegation { get; init; }
    public bool IsDomainController { get; init; }
    public bool SensitiveNoDelegation { get; init; }
    public bool InProtectedUsers { get; set; }

    /// <summary>Yüksek değerli hedef ise nedeni (ör. "Domain Admins"); değilse null. Sınıflandırıcı doldurur.</summary>
    public string? HvtReason { get; internal set; }
    /// <summary>Katman 0: ele geçirilmesi etki alanının ele geçirilmesi demektir.</summary>
    public bool IsTier0 { get; internal set; }
    public bool IsHvt => HvtReason != null;

    public bool IsPrincipal => Kind is NodeKind.User or NodeKind.Group or NodeKind.Computer;
    public bool IsKerberoastable => Kind == NodeKind.User && Enabled && Spns.Length > 0 && !Name.Equals("krbtgt", StringComparison.OrdinalIgnoreCase);
    public bool IsAsRepRoastable => Kind == NodeKind.User && Enabled && DontRequirePreauth;

    public string KindText => Kind switch
    {
        NodeKind.User => "Kullanıcı",
        NodeKind.Group => "Grup",
        NodeKind.Computer => "Bilgisayar",
        NodeKind.Gpo => "GPO",
        NodeKind.Ou => "OU",
        NodeKind.Domain => "Etki alanı",
        _ => "Kapsayıcı",
    };

    public string FlagsText
    {
        get
        {
            var f = new List<string>();
            if (IsKerberoastable) f.Add("Kerberoast edilebilir");
            if (IsAsRepRoastable) f.Add("AS-REP edilebilir");
            if (TrustedForDelegation && !IsDomainController) f.Add("Kısıtsız yetki devri");
            if (AdminCount == 1) f.Add("adminCount=1");
            if (InProtectedUsers) f.Add("Protected Users");
            if (!Enabled && Kind is NodeKind.User or NodeKind.Computer) f.Add("Devre dışı");
            return string.Join(", ", f);
        }
    }
}

public sealed record RawEdge(string From, string To, EdgeKind Kind, string? Detail = null);

public sealed class DirectoryData
{
    public required string DomainName { get; init; }
    public string? Server { get; init; }
    public DateTime CollectedUtc { get; init; } = DateTime.UtcNow;
    public bool IsDemo { get; init; }
    public List<DirNode> Nodes { get; init; } = [];
    public List<RawEdge> Edges { get; init; } = [];
    public List<string> Warnings { get; init; } = [];
}

public interface IDirectorySource
{
    Task<DirectoryData> LoadAsync(IProgress<string>? progress, CancellationToken ct);
}

public static class WellKnown
{
    public const string Everyone = "S-1-1-0";
    public const string AuthenticatedUsers = "S-1-5-11";

    /// <summary>ACE'lerde görülen ama saldırı yolu açısından anlamsız (sistem) güvenilen taraflar.</summary>
    public static readonly HashSet<string> IgnoredTrustees = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-5-18", // SYSTEM
        "S-1-3-0",  // CREATOR OWNER
        "S-1-5-10", // SELF
        "S-1-5-9",  // Enterprise Domain Controllers
    };

    public static bool IsDomainRid(string sid, int rid) =>
        sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) && sid.EndsWith("-" + rid, StringComparison.Ordinal);
}
