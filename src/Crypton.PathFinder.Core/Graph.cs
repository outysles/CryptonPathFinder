namespace Crypton.PathFinder.Core;

public sealed record GraphEdge(int From, int To, EdgeKind Kind, string? Detail)
{
    public EdgeInfo Info => EdgeCatalog.Get(Kind);
}

/// <summary>Yüksek değerli hedef (HVT) sınıflandırması.</summary>
public static class HighValue
{
    private static readonly (int Rid, string Name, bool Tier0)[] DomainRids =
    [
        (512, "Domain Admins", true), (519, "Enterprise Admins", true), (518, "Schema Admins", true),
        (516, "Domain Controllers", true), (526, "Key Admins", false), (527, "Enterprise Key Admins", false),
    ];
    private static readonly (string Sid, string Name, bool Tier0)[] Builtin =
    [
        ("S-1-5-32-544", "Administrators", true), ("S-1-5-32-548", "Account Operators", false),
        ("S-1-5-32-549", "Server Operators", false), ("S-1-5-32-550", "Print Operators", false),
        ("S-1-5-32-551", "Backup Operators", false),
    ];

    public static void Classify(IEnumerable<DirNode> nodes)
    {
        foreach (var n in nodes)
        {
            n.HvtReason = null;
            n.IsTier0 = false;
            foreach (var (rid, name, t0) in DomainRids)
                if (WellKnown.IsDomainRid(n.Id, rid)) Mark(n, name, t0);
            foreach (var (sid, name, t0) in Builtin)
                if (n.Id.Equals(sid, StringComparison.OrdinalIgnoreCase)) Mark(n, name, t0);
            if (n.Kind == NodeKind.Group && n.Name.Equals("DnsAdmins", StringComparison.OrdinalIgnoreCase)) Mark(n, "DnsAdmins", false);
            if (n.Kind == NodeKind.Computer && n.IsDomainController) Mark(n, "Etki alanı denetleyicisi", true);
            if (n.Kind == NodeKind.Domain) Mark(n, "Etki alanı nesnesi", true);
        }
    }

    private static void Mark(DirNode n, string reason, bool tier0)
    {
        n.HvtReason ??= reason;
        n.IsTier0 |= tier0;
    }

    /// <summary>SDProp ile korunan gruplar (AdminSDHolder kenarlarının hedefi).</summary>
    public static bool IsSdPropProtected(DirNode n) =>
        n.Kind == NodeKind.Group && n.IsHvt && n.HvtReason is not ("DnsAdmins" or "Key Admins" or "Enterprise Key Admins");
}

/// <summary>Yönlü saldırı grafiği: kenar A→B, "A, B'yi denetleyebilir / B'nin haklarını kazanır" demektir.</summary>
public sealed class AttackGraph
{
    public IReadOnlyList<DirNode> Nodes { get; }
    public IReadOnlyList<GraphEdge> Edges { get; }
    public string DomainName { get; }
    public bool IsDemo { get; }
    public DateTime CollectedUtc { get; }
    public IReadOnlyList<string> Warnings { get; }
    internal readonly List<int>[] Out;
    internal readonly List<int>[] In;
    private readonly Dictionary<string, int> _index;

    private AttackGraph(DirectoryData d, List<DirNode> nodes, List<GraphEdge> edges, Dictionary<string, int> index)
    {
        DomainName = d.DomainName;
        IsDemo = d.IsDemo;
        CollectedUtc = d.CollectedUtc;
        Warnings = d.Warnings;
        Nodes = nodes;
        Edges = edges;
        _index = index;
        Out = new List<int>[nodes.Count];
        In = new List<int>[nodes.Count];
        for (var i = 0; i < nodes.Count; i++) { Out[i] = []; In[i] = []; }
        for (var e = 0; e < edges.Count; e++)
        {
            Out[edges[e].From].Add(e);
            In[edges[e].To].Add(e);
        }
    }

    public int? IndexOf(string id) => _index.TryGetValue(id, out var i) ? i : null;

    public static AttackGraph Build(DirectoryData d)
    {
        var nodes = new List<DirNode>();
        var index = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        void AddNode(DirNode n)
        {
            if (index.ContainsKey(n.Id)) return;
            index[n.Id] = nodes.Count;
            nodes.Add(n);
        }
        foreach (var n in d.Nodes) AddNode(n);
        AddNode(new DirNode { Id = WellKnown.AuthenticatedUsers, Name = "Authenticated Users", Kind = NodeKind.Group });
        AddNode(new DirNode { Id = WellKnown.Everyone, Name = "Everyone", Kind = NodeKind.Group });
        HighValue.Classify(nodes);

        var raw = new List<RawEdge>(d.Edges);
        foreach (var n in nodes)
            if (n.Kind is NodeKind.User or NodeKind.Computer && n.Enabled) raw.Add(new RawEdge(n.Id, WellKnown.AuthenticatedUsers, EdgeKind.MemberOf, "örtük"));
        raw.Add(new RawEdge(WellKnown.AuthenticatedUsers, WellKnown.Everyone, EdgeKind.MemberOf, "örtük"));
        var holder = nodes.FirstOrDefault(n => n.Kind == NodeKind.Container && n.Name.Equals("AdminSDHolder", StringComparison.OrdinalIgnoreCase));
        if (holder != null)
            foreach (var g in nodes.Where(HighValue.IsSdPropProtected)) raw.Add(new RawEdge(holder.Id, g.Id, EdgeKind.AdminSdHolder));

        var seen = new HashSet<(int, int, EdgeKind)>();
        var edges = new List<GraphEdge>();
        foreach (var e in raw)
        {
            if (!index.TryGetValue(e.From, out var f) || !index.TryGetValue(e.To, out var t) || f == t) continue;
            if (seen.Add((f, t, e.Kind))) edges.Add(new GraphEdge(f, t, e.Kind, e.Detail));
        }
        return new AttackGraph(d, nodes, edges, index);
    }

    /// <summary>Bir grubun iç içe üyelikler dahil etkin üyeleri (döngülere dayanıklı).</summary>
    public IReadOnlyList<int> EffectiveMembers(int group)
    {
        var seen = new HashSet<int> { group };
        var q = new Queue<int>();
        q.Enqueue(group);
        var result = new List<int>();
        while (q.Count > 0)
        {
            var cur = q.Dequeue();
            foreach (var ei in In[cur])
            {
                var e = Edges[ei];
                if (e.Kind != EdgeKind.MemberOf || !seen.Add(e.From)) continue;
                result.Add(e.From);
                q.Enqueue(e.From);
            }
        }
        return result;
    }
}

/// <summary>Bir hedefe ters BFS sonucu: her düğüm için hedefe en kısa uzaklık ve yoldaki ilk kenar.</summary>
public sealed class Reach
{
    public required int Target { get; init; }
    public required int[] Dist { get; init; }
    public required int[] NextEdge { get; init; }
    public bool CanReach(int node) => Dist[node] > 0;
}

public sealed record PathStep(DirNode From, DirNode To, GraphEdge Edge)
{
    public EdgeInfo Info => Edge.Info;
}

public sealed class AttackPath
{
    public required DirNode Start { get; init; }
    public required DirNode Target { get; init; }
    public required IReadOnlyList<PathStep> Steps { get; init; }
    public int Hops => Steps.Count;
    public Severity Severity => Target.IsTier0 ? Severity.Kritik : Severity.Yüksek;
    public string ChainText => Start.Name + string.Concat(Steps.Select(s => $" -[{s.Info.Label}]-> {s.To.Name}"));
    public string ShortText => string.Join(" → ", new[] { Start.Name }.Concat(Steps.Select(s => s.To.Name)));
    public string MitreText => string.Join(", ", Steps.Select(s => s.Info.Mitre).Where(m => m != "—").Distinct());
}

public sealed record TargetSummary(DirNode Node, int ReachingPrincipals, int ReachingNonAdmin, int? ShortestNonAdminHops);

public sealed record RiskyPrincipal(DirNode Node, int ReachableTargets, int ShortestHops, IReadOnlyList<DirNode> Targets)
{
    public string TargetsText => string.Join(", ", Targets.Select(t => t.Name));
}

public enum StartMode { BroadGroups, AllNonAdmin, Roastable, Single }

/// <summary>Grafik analizi: hedef başına ters BFS, en kısa yollar, etki alanı (blast radius) ve sıralama.</summary>
public sealed class Analysis
{
    public const int DefaultMaxPaths = 2000;
    public AttackGraph Graph { get; }
    public IReadOnlyList<int> Targets { get; }
    public IReadOnlyDictionary<int, Reach> ReachByTarget { get; }
    /// <summary>Katman 0'a yalnızca üyelik yoluyla ulaşan (yani zaten yönetici olan) düğümler ve tüm HVT'ler.</summary>
    public bool[] IsAdmin { get; }
    public IReadOnlyList<TargetSummary> TargetSummaries { get; }
    public IReadOnlyList<RiskyPrincipal> RiskyPrincipals { get; }

    public Analysis(AttackGraph g)
    {
        Graph = g;
        var n = g.Nodes.Count;
        Targets = Enumerable.Range(0, n).Where(i => g.Nodes[i].IsHvt).ToList();
        ReachByTarget = Targets.ToDictionary(t => t, t => ReverseBfs(g, t, null));

        IsAdmin = new bool[n];
        foreach (var t in Targets)
        {
            IsAdmin[t] = true;
            if (!g.Nodes[t].IsTier0) continue;
            foreach (var m in g.EffectiveMembers(t)) IsAdmin[m] = true;
        }
        // Örtük geniş gruplar hiçbir zaman "yönetici" sayılmaz.
        foreach (var id in new[] { WellKnown.AuthenticatedUsers, WellKnown.Everyone })
            if (g.IndexOf(id) is { } wi) IsAdmin[wi] = false;

        TargetSummaries = Targets.Select(t =>
        {
            var r = ReachByTarget[t];
            int all = 0, non = 0, best = int.MaxValue;
            for (var i = 0; i < n; i++)
            {
                if (!r.CanReach(i) || !g.Nodes[i].IsPrincipal) continue;
                all++;
                if (IsAdmin[i]) continue;
                non++;
                best = Math.Min(best, r.Dist[i]);
            }
            return new TargetSummary(g.Nodes[t], all, non, best == int.MaxValue ? null : best);
        }).OrderByDescending(s => s.Node.IsTier0).ThenByDescending(s => s.ReachingNonAdmin).ThenBy(s => s.Node.Name).ToList();

        var risky = new List<RiskyPrincipal>();
        for (var i = 0; i < n; i++)
        {
            if (IsAdmin[i] || !IsStartCandidate(g.Nodes[i])) continue;
            var hit = Targets.Where(t => ReachByTarget[t].CanReach(i)).ToList();
            if (hit.Count == 0) continue;
            risky.Add(new RiskyPrincipal(g.Nodes[i], hit.Count, hit.Min(t => ReachByTarget[t].Dist[i]),
                hit.OrderByDescending(t => g.Nodes[t].IsTier0).Select(t => g.Nodes[t]).ToList()));
        }
        RiskyPrincipals = risky.OrderByDescending(r => r.ReachableTargets).ThenBy(r => r.ShortestHops).ThenBy(r => r.Node.Name).ToList();
    }

    private static bool IsStartCandidate(DirNode n) => n.IsPrincipal && (n.Kind == NodeKind.Group || n.Enabled);

    internal static Reach ReverseBfs(AttackGraph g, int target, Func<GraphEdge, bool>? filter)
    {
        var n = g.Nodes.Count;
        var dist = new int[n];
        var next = new int[n];
        Array.Fill(next, -1);
        var visited = new bool[n];
        visited[target] = true;
        var q = new Queue<int>();
        q.Enqueue(target);
        while (q.Count > 0)
        {
            var cur = q.Dequeue();
            foreach (var ei in g.In[cur])
            {
                var e = g.Edges[ei];
                if (visited[e.From] || (filter != null && !filter(e))) continue;
                visited[e.From] = true;
                dist[e.From] = dist[cur] + 1;
                next[e.From] = ei;
                q.Enqueue(e.From);
            }
        }
        return new Reach { Target = target, Dist = dist, NextEdge = next };
    }

    public AttackPath? PathTo(int start, int target)
    {
        if (!ReachByTarget.TryGetValue(target, out var r))
            r = ReverseBfs(Graph, target, null);
        if (start == target || !r.CanReach(start)) return null;
        var steps = new List<PathStep>();
        var cur = start;
        while (cur != target)
        {
            var e = Graph.Edges[r.NextEdge[cur]];
            steps.Add(new PathStep(Graph.Nodes[e.From], Graph.Nodes[e.To], e));
            cur = e.To;
        }
        return new AttackPath { Start = Graph.Nodes[start], Target = Graph.Nodes[target], Steps = steps };
    }

    public IReadOnlyList<int> StartSet(StartMode mode, int? single = null)
    {
        var g = Graph;
        return mode switch
        {
            StartMode.Single => single is { } s ? [s] : [],
            StartMode.BroadGroups => Enumerable.Range(0, g.Nodes.Count).Where(i =>
            {
                var id = g.Nodes[i].Id;
                return id is WellKnown.Everyone or WellKnown.AuthenticatedUsers || WellKnown.IsDomainRid(id, 513) || WellKnown.IsDomainRid(id, 515);
            }).ToList(),
            StartMode.Roastable => Enumerable.Range(0, g.Nodes.Count).Where(i => !IsAdmin[i] && (g.Nodes[i].IsKerberoastable || g.Nodes[i].IsAsRepRoastable)).ToList(),
            _ => Enumerable.Range(0, g.Nodes.Count).Where(i => !IsAdmin[i] && IsStartCandidate(g.Nodes[i])).ToList(),
        };
    }

    /// <summary>
    /// Başlangıç kümesinden hedeflere en kısa yollar. Ara düğümü başka bir HVT olan yollar (o HVT'ye giden daha kısa yol zaten listelenir)
    /// ve çoklu başlangıçta ilk adımı kümedeki bir gruba üyelik olan yollar (grubun yolu zaten listelenir) atlanır.
    /// </summary>
    public IReadOnlyList<AttackPath> FindPaths(IReadOnlyList<int> starts, int? targetFilter = null, int maxPaths = DefaultMaxPaths)
    {
        var startSet = starts.ToHashSet();
        var result = new List<AttackPath>();
        foreach (var t in Targets)
        {
            if (targetFilter is { } tf && tf != t) continue;
            foreach (var s in starts)
            {
                var p = PathTo(s, t);
                if (p == null) continue;
                var interior = p.Steps.Take(p.Steps.Count - 1).Select(st => st.To).ToList();
                if (interior.Any(x => x.IsHvt)) continue;
                if (starts.Count > 1 && p.Steps[0].Edge.Kind == EdgeKind.MemberOf && startSet.Contains(p.Steps[0].Edge.To)) continue;
                result.Add(p);
            }
        }
        return result.OrderBy(p => p.Severity).ThenBy(p => p.Hops).ThenBy(p => p.Start.Name).ThenBy(p => p.Target.Name).Take(maxPaths).ToList();
    }

    public int? DomainAdmins => Targets.Cast<int?>().FirstOrDefault(t => WellKnown.IsDomainRid(Graph.Nodes[t!.Value].Id, 512));

    /// <summary>Ayrıcalıksız herhangi bir ilkeden Domain Admins'e yol var mı (CLI çıkış kodu buna göre belirlenir).</summary>
    public bool HasLowPrivPathToDomainAdmins()
    {
        if (DomainAdmins is not { } da) return false;
        var r = ReachByTarget[da];
        return StartSet(StartMode.AllNonAdmin).Any(r.CanReach);
    }

    public IReadOnlyList<(DirNode Principal, AttackPath Path)> WhoCanReach(int target, bool nonAdminOnly = true)
    {
        var r = ReachByTarget[target];
        var list = new List<(DirNode, AttackPath)>();
        for (var i = 0; i < Graph.Nodes.Count; i++)
        {
            if (!r.CanReach(i) || !Graph.Nodes[i].IsPrincipal || (nonAdminOnly && IsAdmin[i])) continue;
            if (PathTo(i, target) is { } p) list.Add((Graph.Nodes[i], p));
        }
        return list.OrderBy(x => x.Item2.Hops).ThenBy(x => x.Item1.Name).ToList();
    }
}
