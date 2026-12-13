using System.Text.Json;

namespace Crypton.PathFinder.Core;

public sealed class UserException(string message) : Exception(message);

public sealed class CliOptions
{
    public bool Help { get; init; }
    public string? ReportPath { get; init; }
    public string? Server { get; init; }
    public bool UseLdaps { get; init; }
    public bool Demo { get; init; }
}

public static class CliExitCodes
{
    public const int NoPath = 0, PathToDomainAdmins = 1, Error = 2;
}

public static class Cli
{
    public const string Usage =
        "Kullanım: CryptonPathFinder.exe --analyze [--server <dc veya etki alanı>] [--ldaps] [--report <yol.md|.html|.csv>] [--demo]\n" +
        "Oturum açmış Windows kullanıcısıyla salt okunur LDAP analizi yapar (parola komut satırından alınmaz).\n" +
        "--demo: sentetik demo verisini kullanır (gerçek etki alanı değil).\n" +
        "Çıkış kodları: 0 = ayrıcalıksız ilkeden Domain Admins'e yol yok, 1 = yol var, 2 = hata.";

    /// <summary>Argüman yoksa null (arayüz modu). Hatalı kullanımda UserException.</summary>
    public static CliOptions? Parse(IReadOnlyList<string> args)
    {
        if (args.Count == 0) return null;
        bool analyze = false, ldaps = false, demo = false;
        string? report = null, server = null;
        for (var i = 0; i < args.Count; i++)
        {
            var a = args[i];
            switch (a.ToLowerInvariant())
            {
                case "--help" or "-h" or "/?": return new CliOptions { Help = true };
                case "--analyze": analyze = true; break;
                case "--ldaps": ldaps = true; break;
                case "--demo": demo = true; break;
                case "--report": report = Value(args, ref i, a); break;
                case "--server": server = Value(args, ref i, a); break;
                default: throw new UserException($"Bilinmeyen argüman: '{a}'.\n{Usage}");
            }
        }
        if (!analyze) throw new UserException($"--analyze zorunludur.\n{Usage}");
        if (report != null)
        {
            if (report.IndexOfAny(Path.GetInvalidPathChars()) >= 0) throw new UserException("Rapor yolu geçersiz.");
            if (Path.GetExtension(report).ToLowerInvariant() is not (".md" or ".html" or ".htm" or ".csv"))
                throw new UserException("Rapor uzantısı .md, .html veya .csv olmalıdır.");
        }
        if (server != null && (server.Length > 255 || server.Any(ch => char.IsWhiteSpace(ch) || ch is '(' or ')' or '*' or '\\' or '/')))
            throw new UserException("Sunucu adı geçersiz.");
        return new CliOptions { ReportPath = report, Server = server, UseLdaps = ldaps, Demo = demo };
    }

    private static string Value(IReadOnlyList<string> args, ref int i, string name)
    {
        if (i + 1 >= args.Count || args[i + 1].StartsWith("--")) throw new UserException($"{name} için değer eksik.\n{Usage}");
        return args[++i];
    }

    public static IDirectorySource DefaultSource(CliOptions o) =>
        o.Demo ? new DemoDirectorySource() : new LdapCollector(new LdapOptions { Server = o.Server, UseLdaps = o.UseLdaps });

    /// <summary>Başsız analiz. Ayrıcalıksız bir ilkeden Domain Admins'e yol varsa 1 döner.</summary>
    public static int Run(IReadOnlyList<string> args, TextWriter output, TextWriter error, Func<CliOptions, IDirectorySource>? sourceFactory = null)
    {
        try
        {
            var o = Parse(args) ?? throw new UserException(Usage);
            if (o.Help) { output.WriteLine(Usage); return CliExitCodes.NoPath; }
            var source = (sourceFactory ?? DefaultSource)(o);
            var data = source.LoadAsync(null, CancellationToken.None).GetAwaiter().GetResult();
            var a = new Analysis(AttackGraph.Build(data));
            var paths = a.FindPaths(a.StartSet(StartMode.AllNonAdmin));
            var hasPath = a.HasLowPrivPathToDomainAdmins();
            output.WriteLine($"Crypton PathFinder: {data.DomainName}{(data.IsDemo ? " — DEMO VERİSİ (sentetik)" : "")}");
            output.WriteLine($"  {a.Graph.Nodes.Count} düğüm, {a.Graph.Edges.Count} ilişki, {a.Targets.Count} yüksek değerli hedef.");
            output.WriteLine($"  {paths.Count} saldırı yolu, {a.RiskyPrincipals.Count} riskli ayrıcalıksız ilke.");
            output.WriteLine(hasPath ? "  SONUÇ: Ayrıcalıksız bir ilkeden Domain Admins'e yol VAR." : "  SONUÇ: Ayrıcalıksız ilkelerden Domain Admins'e yol bulunamadı.");
            foreach (var w in data.Warnings) output.WriteLine("  Uyarı: " + w);
            if (o.ReportPath != null)
            {
                ReportWriter.Save(o.ReportPath, ReportWriter.ForPath(o.ReportPath, a, paths));
                output.WriteLine($"  Rapor: {Path.GetFullPath(o.ReportPath)}");
            }
            return hasPath ? CliExitCodes.PathToDomainAdmins : CliExitCodes.NoPath;
        }
        catch (UserException ex)
        {
            error.WriteLine(ex.Message);
            return CliExitCodes.Error;
        }
        catch (Exception ex)
        {
            error.WriteLine(AdErrors.ToTurkish(ex));
            return CliExitCodes.Error;
        }
    }
}

/// <summary>Uygulama ayarları. Parola asla saklanmaz.</summary>
public sealed class AppSettings
{
    public bool UseCurrentDomain { get; set; } = true;
    public string? Server { get; set; }
    public bool UseLdaps { get; set; }
    public string? UserName { get; set; }
    public bool UseAltCreds { get; set; }

    public static string DataDir()
    {
        var env = Environment.GetEnvironmentVariable("CRYPTON_PF_DATA_DIR");
        return !string.IsNullOrWhiteSpace(env) ? env : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Crypton", "PathFinder");
    }

    private static string FilePath(string dir) => Path.Combine(dir, "settings.json");

    public static AppSettings Load(string dir)
    {
        try { return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath(dir))) ?? new(); }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { return new(); }
    }

    public void Save(string dir)
    {
        Directory.CreateDirectory(dir);
        var tmp = FilePath(dir) + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(tmp, FilePath(dir), true);
    }
}
