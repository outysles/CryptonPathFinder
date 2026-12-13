using Crypton.PathFinder.Core;
using static Crypton.PathFinder.Core.DemoDirectorySource;

namespace Crypton.PathFinder.Tests;

internal static class Build
{
    public static DirNode U(int rid, string name, bool enabled = true) => new() { Id = Sid(rid), Name = name, Kind = NodeKind.User, Enabled = enabled };
    public static DirNode G(int rid, string name) => new() { Id = Sid(rid), Name = name, Kind = NodeKind.Group };
    public static RawEdge E(int from, int to, EdgeKind k) => new(Sid(from), Sid(to), k);

    public static Analysis Analyze(IEnumerable<DirNode> nodes, IEnumerable<RawEdge> edges) =>
        new(AttackGraph.Build(new DirectoryData { DomainName = "test.local", Nodes = nodes.ToList(), Edges = edges.ToList() }));

    public static int Idx(this Analysis a, int rid) => a.Graph.IndexOf(Sid(rid))!.Value;
}

public class AceMapperTests
{
    private const string Target = "S-1-5-21-1000-2000-3000-2000";
    private const string Trustee = "S-1-5-21-1000-2000-3000-3000";

    [Fact]
    public void GenericAll_SuppressesLesserRights()
    {
        var edges = AceMapper.FromSddl($"O:BAD:(A;;GA;;;{Trustee})(A;;WD;;;{Trustee})", Target, NodeKind.User);
        Assert.Contains(edges, e => e.From == Trustee && e.Kind == EdgeKind.GenericAll);
        Assert.DoesNotContain(edges, e => e.From == Trustee && e.Kind == EdgeKind.WriteDacl);
    }

    [Fact]
    public void FullControlMask_IsGenericAll()
    {
        var edges = AceMapper.FromSddl($"D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;{Trustee})", Target, NodeKind.Group);
        Assert.Contains(edges, e => e.Kind == EdgeKind.GenericAll);
    }

    [Fact]
    public void WriteDacl_WriteOwner_GenericWrite()
    {
        var edges = AceMapper.FromSddl($"D:(A;;WDWO;;;{Trustee})(A;;WP;;;S-1-5-21-1000-2000-3000-3001)", Target, NodeKind.User);
        Assert.Contains(edges, e => e.Kind == EdgeKind.WriteDacl && e.From == Trustee);
        Assert.Contains(edges, e => e.Kind == EdgeKind.WriteOwner && e.From == Trustee);
        Assert.Contains(edges, e => e.Kind == EdgeKind.GenericWrite && e.From.EndsWith("-3001"));
    }

    [Fact]
    public void ExtendedRights_ForceChangePassword_And_All()
    {
        var edges = AceMapper.FromSddl(
            $"D:(OA;;CR;00299570-246d-11d0-a768-00aa006e0529;;{Trustee})(A;;CR;;;S-1-5-21-1000-2000-3000-3001)", Target, NodeKind.User);
        Assert.Contains(edges, e => e.Kind == EdgeKind.ForceChangePassword && e.From == Trustee);
        Assert.Contains(edges, e => e.Kind == EdgeKind.AllExtendedRights && e.From.EndsWith("-3001"));
    }

    [Fact]
    public void AddMember_FromMemberWriteProperty_And_Self()
    {
        var edges = AceMapper.FromSddl(
            $"D:(OA;;WP;bf9679c0-0de6-11d0-a285-00aa003049e2;;{Trustee})(OA;;SW;bf9679c0-0de6-11d0-a285-00aa003049e2;;S-1-5-11)", Target, NodeKind.Group);
        Assert.Contains(edges, e => e.Kind == EdgeKind.AddMember && e.From == Trustee);
        Assert.Contains(edges, e => e.Kind == EdgeKind.AddMember && e.From == "S-1-5-11");
    }

    [Fact]
    public void Owner_ProducesOwnsEdge_ButSystemIgnored()
    {
        Assert.Contains(AceMapper.FromSddl($"O:{Trustee}D:", Target, NodeKind.User), e => e.Kind == EdgeKind.Owns && e.From == Trustee);
        Assert.Empty(AceMapper.FromSddl("O:SYD:(A;;GA;;;SY)", Target, NodeKind.User));
    }

    [Fact]
    public void InheritOnly_And_Deny_AreIgnored()
    {
        var edges = AceMapper.FromSddl($"D:(A;IO;GA;;;{Trustee})(D;;GA;;;S-1-5-21-1000-2000-3000-3001)", Target, NodeKind.User);
        Assert.Empty(edges);
    }

    [Fact]
    public void InheritedObjectType_MustMatchTargetClass()
    {
        // Yalnızca grup nesnelerine uygulanan ACE, kullanıcı hedefte kenar üretmemeli.
        var sddl = $"D:(OA;;WP;;bf967a9c-0de6-11d0-a285-00aa003049e2;{Trustee})";
        Assert.Empty(AceMapper.FromSddl(sddl, Target, NodeKind.User));
        Assert.Contains(AceMapper.FromSddl(sddl, Target, NodeKind.Group), e => e.Kind == EdgeKind.GenericWrite);
    }

    [Fact]
    public void DCSync_RequiresBothReplicationRights_OnDomain()
    {
        var both = $"D:(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;{Trustee})(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;{Trustee})" +
                   "(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1000-2000-3000-3001)";
        var edges = AceMapper.FromSddl(both, DomainSid, NodeKind.Domain);
        Assert.Contains(edges, e => e.Kind == EdgeKind.DCSync && e.From == Trustee);
        Assert.DoesNotContain(edges, e => e.Kind == EdgeKind.DCSync && e.From.EndsWith("-3001"));
    }

    [Fact]
    public void WriteOnGpo_BecomesGpoEdit()
    {
        var edges = AceMapper.FromSddl($"D:(A;;RPWP;;;{Trustee})", "CN={X},CN=POLICIES", NodeKind.Gpo);
        Assert.Contains(edges, e => e.Kind == EdgeKind.GpoEdit);
        Assert.DoesNotContain(edges, e => e.Kind == EdgeKind.GenericWrite);
    }

    [Fact]
    public void RbcdDescriptor_YieldsAllowedSids()
    {
        var sd = new System.Security.AccessControl.RawSecurityDescriptor($"O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;{Trustee})");
        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        Assert.Equal([Trustee], AceMapper.AllowedSids(bytes).ToArray());
    }
}

public class GraphTests
{
    [Fact]
    public void NestedMembership_IsExpanded_WithCycles()
    {
        var a = Build.Analyze(
            [Build.G(512, "Domain Admins"), Build.G(10, "A"), Build.G(11, "B"), Build.G(12, "C"), Build.U(20, "u")],
            [Build.E(10, 512, EdgeKind.MemberOf), Build.E(11, 10, EdgeKind.MemberOf), Build.E(12, 11, EdgeKind.MemberOf),
             Build.E(11, 12, EdgeKind.MemberOf), Build.E(20, 12, EdgeKind.MemberOf)]);
        var members = a.Graph.EffectiveMembers(a.Idx(512)).Select(i => a.Graph.Nodes[i].Name).ToHashSet();
        Assert.Equal(["A", "B", "C", "u"], members.Order());
        Assert.True(a.IsAdmin[a.Idx(20)]); // iç içe üyelik yoluyla yönetici
    }

    [Fact]
    public void ShortestPath_FromLowPrivUser_ToDomainAdmins()
    {
        var a = Build.Analyze(
            [Build.G(512, "Domain Admins"), Build.G(30, "Helpdesk"), Build.U(31, "bob"), Build.U(32, "it.admin"), Build.G(33, "IT Admins")],
            [Build.E(31, 30, EdgeKind.MemberOf), Build.E(30, 32, EdgeKind.ForceChangePassword), Build.E(32, 33, EdgeKind.MemberOf),
             Build.E(33, 512, EdgeKind.MemberOf), Build.E(31, 33, EdgeKind.GenericWrite) /* daha uzun değil: bob→IT Admins→DA */]);
        var p = a.PathTo(a.Idx(31), a.Idx(512))!;
        Assert.Equal(2, p.Hops);
        Assert.Equal("bob → IT Admins → Domain Admins", p.ShortText);
        Assert.Equal(Severity.Kritik, p.Severity);
        Assert.True(a.HasLowPrivPathToDomainAdmins());
    }

    [Fact]
    public void NoPath_WhenOnlyAdminsReachTargets()
    {
        var a = Build.Analyze(
            [Build.G(512, "Domain Admins"), Build.U(40, "admin"), Build.U(41, "user"), Build.G(42, "Proje")],
            [Build.E(40, 512, EdgeKind.MemberOf), Build.E(41, 42, EdgeKind.MemberOf), Build.E(512, 42, EdgeKind.GenericAll)]);
        Assert.False(a.HasLowPrivPathToDomainAdmins());
        Assert.Null(a.PathTo(a.Idx(41), a.Idx(512)));
        Assert.Empty(a.RiskyPrincipals);
        Assert.Empty(a.FindPaths(a.StartSet(StartMode.AllNonAdmin)));
    }

    [Fact]
    public void Cycles_DoNotHang_AndPathStillFound()
    {
        var a = Build.Analyze(
            [Build.G(512, "Domain Admins"), Build.U(50, "x"), Build.U(51, "y"), Build.U(52, "z")],
            [Build.E(50, 51, EdgeKind.GenericAll), Build.E(51, 52, EdgeKind.GenericAll), Build.E(52, 50, EdgeKind.GenericAll),
             Build.E(52, 512, EdgeKind.AddMember)]);
        Assert.Equal(3, a.PathTo(a.Idx(50), a.Idx(512))!.Hops);
    }

    [Fact]
    public void BlastRadius_CountsReachingPrincipals()
    {
        var a = Build.Analyze(
            [Build.G(512, "Domain Admins"), Build.G(60, "G"), Build.U(61, "a"), Build.U(62, "b"), Build.U(63, "c"), Build.U(64, "admin")],
            [Build.E(61, 60, EdgeKind.MemberOf), Build.E(62, 60, EdgeKind.MemberOf), Build.E(60, 512, EdgeKind.AddMember),
             Build.E(64, 512, EdgeKind.MemberOf)]);
        var da = a.TargetSummaries.Single(t => t.Node.Name == "Domain Admins");
        Assert.Equal(3, da.ReachingNonAdmin); // G, a, b (c ulaşamaz, admin yönetici)
        Assert.Equal(1, da.ShortestNonAdminHops);
        Assert.Equal(["a", "b"], a.WhoCanReach(a.Idx(512)).Select(x => x.Principal.Name).Where(n => n.Length == 1 && n != "G").Order());
    }

    [Fact]
    public void Ranking_OrdersByReachableTargetCount()
    {
        var a = Build.Analyze(
            [Build.G(512, "Domain Admins"), new DirNode { Id = "S-1-5-32-551", Name = "Backup Operators", Kind = NodeKind.Group },
             Build.U(70, "iki"), Build.U(71, "bir")],
            [Build.E(70, 512, EdgeKind.AddMember), new RawEdge(Sid(70), "S-1-5-32-551", EdgeKind.AddMember),
             new RawEdge(Sid(71), "S-1-5-32-551", EdgeKind.GenericAll)]);
        Assert.Equal(["iki", "bir"], a.RiskyPrincipals.Select(r => r.Node.Name));
        Assert.Equal(2, a.RiskyPrincipals[0].ReachableTargets);
    }

    [Fact]
    public void Demo_HasExpectedPaths()
    {
        var a = new Analysis(AttackGraph.Build(DemoDirectorySource.Create()));
        Assert.True(a.HasLowPrivPathToDomainAdmins());
        var bob = a.Graph.IndexOf(Sid(1202))!.Value;
        Assert.Equal("bob → Helpdesk → it.admin → IT Admins → Domain Admins", a.PathTo(bob, a.DomainAdmins!.Value)!.ShortText);
        var broad = a.FindPaths(a.StartSet(StartMode.BroadGroups));
        Assert.Contains(broad, p => p.Start.Name == "Domain Users" && p.Target.Name == "DC01$" && p.Steps.Any(s => s.Edge.Kind == EdgeKind.GpLink));
        Assert.Contains(a.FindPaths(a.StartSet(StartMode.Roastable)), p => p.Start.Name == "svc_sql" && p.Target.Name == "Backup Operators");
        Assert.DoesNotContain(a.RiskyPrincipals, r => r.Node.Name == "it.admin"); // yönetici
        // AdminSDHolder yayılımı
        var carol = a.Graph.IndexOf(Sid(1203))!.Value;
        Assert.Contains(a.PathTo(carol, a.DomainAdmins!.Value)!.Steps, s => s.Edge.Kind == EdgeKind.AdminSdHolder);
    }

    [Fact]
    public void FindPaths_SkipsPathsThroughOtherTargets()
    {
        var a = Build.Analyze(
            [Build.G(512, "Domain Admins"), new DirNode { Id = "S-1-5-32-551", Name = "Backup Operators", Kind = NodeKind.Group }, Build.U(80, "u")],
            [new RawEdge(Sid(80), "S-1-5-32-551", EdgeKind.AddMember), new RawEdge("S-1-5-32-551", Sid(512), EdgeKind.GenericAll)]);
        var paths = a.FindPaths([a.Idx(80)]);
        Assert.Single(paths);
        Assert.Equal("Backup Operators", paths[0].Target.Name);
    }

    [Fact]
    public void EveryEdgeKind_HasTurkishExplanationAndRemediation()
    {
        foreach (var k in Enum.GetValues<EdgeKind>())
        {
            var i = EdgeCatalog.Get(k);
            Assert.False(string.IsNullOrWhiteSpace(i.Explanation));
            Assert.False(string.IsNullOrWhiteSpace(i.Remediation));
        }
    }
}

public class LdapHelperTests
{
    [Fact]
    public void Escape_FilterValue()
    {
        Assert.Equal(@"a\2a\28b\29\5c\00", LdapCollector.Escape("a*(b)\\\0"));
    }

    [Fact]
    public void GpLink_Parse_SkipsDisabled()
    {
        var links = LdapCollector.ParseGpLinks("[LDAP://cn={A},cn=policies,cn=system,DC=x;0][LDAP://cn={B},cn=policies,cn=system,DC=x;1][LDAP://cn={C},cn=policies,cn=system,DC=x;2]").ToList();
        Assert.Equal(["cn={A},cn=policies,cn=system,DC=x", "cn={C},cn=policies,cn=system,DC=x"], links);
    }

    [Fact]
    public void Dn_And_Spn_Helpers()
    {
        Assert.Equal("OU=Servers,DC=x", LdapCollector.ParentDn(@"CN=Doe\, John,OU=Servers,DC=x"));
        Assert.Equal("dc01.x.local", LdapCollector.SpnHost("cifs/dc01.x.local:445"));
        Assert.Equal("crypton.local", LdapCollector.DnToDns("DC=crypton,DC=local"));
        Assert.Equal(("CORP", "bob"), LdapCollector.SplitUser(@"CORP\bob"));
    }
}

public class ExportAndCliTests
{
    [Theory]
    [InlineData("=HYPERLINK(\"x\")", "\"'=HYPERLINK(\"\"x\"\")\"")]
    [InlineData("+1", "'+1")]
    [InlineData("-2", "'-2")]
    [InlineData("@SUM(A1)", "'@SUM(A1)")]
    [InlineData("a;b", "\"a;b\"")]
    [InlineData("normal", "normal")]
    public void Csv_IsInjectionSafe(string input, string expected) => Assert.Equal(expected, Csv.Cell(input));

    [Fact]
    public void Csv_Paths_EscapesMaliciousNames()
    {
        var a = Build.Analyze([Build.G(512, "Domain Admins"), Build.U(90, "=cmd|' /C calc'!A0")], [Build.E(90, 512, EdgeKind.AddMember)]);
        var csv = Csv.Paths(a.FindPaths([a.Idx(90)]));
        Assert.Contains("'=cmd", csv);
        Assert.DoesNotContain(";=cmd", csv);
    }

    [Fact]
    public void Reports_DescribePathsAndFixes_AndEncodeHtml()
    {
        var a = Build.Analyze([Build.G(512, "Domain Admins"), Build.U(91, "<script>x</script>")], [Build.E(91, 512, EdgeKind.ForceChangePassword)]);
        var paths = a.FindPaths(a.StartSet(StartMode.AllNonAdmin));
        var md = ReportWriter.Markdown(a, paths);
        Assert.Contains("Parola sıfırlama", md);
        Assert.Contains("Düzeltme:", md);
        Assert.Contains("T1098", md);
        var html = ReportWriter.Html(a, paths);
        Assert.Contains("&lt;script&gt;", html);
        Assert.DoesNotContain("<script>", html);
        Assert.Contains("Content-Security-Policy", html);
    }

    [Fact]
    public void Cli_Demo_ExitsOne_AndWritesReport()
    {
        var path = Path.Combine(Path.GetTempPath(), $"pf-{Guid.NewGuid():N}.md");
        try
        {
            var o = new StringWriter();
            var code = Cli.Run(["--analyze", "--demo", "--report", path], o, new StringWriter());
            Assert.Equal(CliExitCodes.PathToDomainAdmins, code);
            Assert.Contains("DEMO", o.ToString());
            Assert.Contains("Domain Admins", File.ReadAllText(path));
        }
        finally { File.Delete(path); }
    }

    private sealed class FixedSource(DirectoryData d) : IDirectorySource
    {
        public Task<DirectoryData> LoadAsync(IProgress<string>? p, CancellationToken ct) => Task.FromResult(d);
    }

    [Fact]
    public void Cli_NoPath_ExitsZero()
    {
        var data = new DirectoryData { DomainName = "temiz.local", Nodes = [Build.G(512, "Domain Admins"), Build.U(1, "u")] };
        Assert.Equal(CliExitCodes.NoPath, Cli.Run(["--analyze"], new StringWriter(), new StringWriter(), _ => new FixedSource(data)));
    }

    [Theory]
    [InlineData("--bogus")]
    [InlineData("--report", "x.exe")]
    public void Cli_BadArguments_ExitTwo(params string[] args)
    {
        var err = new StringWriter();
        Assert.Equal(CliExitCodes.Error, Cli.Run(args, new StringWriter(), err));
        Assert.NotEmpty(err.ToString());
    }

    [Fact]
    public void Cli_Parse_Options()
    {
        var o = Cli.Parse(["--analyze", "--server", "dc01.x.local", "--ldaps", "--report", "r.html"])!;
        Assert.Equal("dc01.x.local", o.Server);
        Assert.True(o.UseLdaps);
        Assert.Null(Cli.Parse([]));
        Assert.Throws<UserException>(() => Cli.Parse(["--analyze", "--server", "a)(b"]));
    }

    [Fact]
    public void Settings_RoundTrip_NeverStoresPassword()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"pf-{Guid.NewGuid():N}");
        try
        {
            new AppSettings { UseCurrentDomain = false, Server = "dc01", UserName = @"CORP\u" }.Save(dir);
            var json = File.ReadAllText(Path.Combine(dir, "settings.json"));
            Assert.DoesNotContain("Password", json, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("dc01", AppSettings.Load(dir).Server);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void CredentialStore_EncryptsAndKeepsPasswordWhenBlank()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"pf-{Guid.NewGuid():N}");
        try
        {
            var store = new CredentialStore(dir);
            Assert.False(store.Exists);
            using (var pwd = new System.Security.SecureString())
            {
                foreach (var c in "Gizli-Parola-42") pwd.AppendChar(c);
                store.Save(@"CORP\kullanici", pwd);
            }
            var raw = File.ReadAllBytes(Path.Combine(dir, "credential.bin"));
            Assert.DoesNotContain("Gizli", System.Text.Encoding.UTF8.GetString(raw));
            Assert.DoesNotContain("kullanici", System.Text.Encoding.UTF8.GetString(raw));

            store.Save("enes@saya.local", null);
            using (var c = store.Load()!)
            {
                Assert.Equal("enes@saya.local", c.UserName);
                Assert.Equal("Gizli-Parola-42", new System.Net.NetworkCredential("", c.Password).Password);
            }
            store.Delete();
            Assert.False(store.Exists);
            Assert.Throws<InvalidOperationException>(() => store.Save("x", null));
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
    }
}
