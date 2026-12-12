using System.Globalization;
using System.Net;
using System.Text;

namespace Crypton.PathFinder.Core;

public static class Csv
{
    /// <summary>Hücreyi CSV için kaçışlar; =, +, -, @ (ve sekme/CR) ile başlayan değerlere ' ekleyerek formül enjeksiyonunu önler.</summary>
    public static string Cell(string? value)
    {
        var v = value ?? "";
        if (v.Length > 0 && v[0] is '=' or '+' or '-' or '@' or '\t' or '\r') v = "'" + v;
        return v.IndexOfAny([';', ',', '"', '\n', '\r']) >= 0 ? "\"" + v.Replace("\"", "\"\"") + "\"" : v;
    }

    public static string Write(IEnumerable<string> header, IEnumerable<IEnumerable<string?>> rows, char sep = ';')
    {
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(sep, header.Select(Cell)));
        foreach (var r in rows) sb.AppendLine(string.Join(sep, r.Select(Cell)));
        return sb.ToString();
    }

    public static string Paths(IEnumerable<AttackPath> paths) => Write(
        ["Önem", "Başlangıç", "Başlangıç türü", "Hedef", "Hedef nedeni", "Adım", "Yol", "MITRE", "Düzeltme (ilk adım)"],
        paths.Select(p => new[]
        {
            p.Severity.ToString(), p.Start.Name, p.Start.KindText, p.Target.Name, p.Target.HvtReason,
            p.Hops.ToString(CultureInfo.InvariantCulture), p.ChainText, p.MitreText, p.Steps[0].Info.Remediation,
        }));

    public static string Risky(IEnumerable<RiskyPrincipal> rows) => Write(
        ["İlke", "Tür", "Ulaşılan hedef sayısı", "En kısa yol (adım)", "Bayraklar", "Hedefler"],
        rows.Select(r => new[] { r.Node.Name, r.Node.KindText, r.ReachableTargets.ToString(CultureInfo.InvariantCulture),
            r.ShortestHops.ToString(CultureInfo.InvariantCulture), r.Node.FlagsText, r.TargetsText }));

    public static string Targets(IEnumerable<TargetSummary> rows) => Write(
        ["Hedef", "Tür", "Neden", "Katman 0", "Ulaşabilen ilke", "Ulaşabilen ayrıcalıksız ilke", "En kısa ayrıcalıksız yol (adım)"],
        rows.Select(t => new[] { t.Node.Name, t.Node.KindText, t.Node.HvtReason, t.Node.IsTier0 ? "Evet" : "Hayır",
            t.ReachingPrincipals.ToString(CultureInfo.InvariantCulture), t.ReachingNonAdmin.ToString(CultureInfo.InvariantCulture),
            t.ShortestNonAdminHops?.ToString(CultureInfo.InvariantCulture) }));
}

public static class ReportWriter
{
    public const string SensitivityNote = "GİZLİ: Bu rapor dizin nesneleri ve ayrıcalık yükseltme yolları içerir. Yalnızca yetkili kişilerle paylaşın.";
    public const string Limits =
        "Yalnızca LDAP ile okunabilen ilişkiler (üyelik, ACL, yetki devri, GPO bağlantıları) analiz edilir. Oturum (session) ve yerel yönetici " +
        "verisi toplanmaz (BloodHound bunlar için SharpHound gibi bir ajan kullanır). Reddetme ACE'leri, OU devralma engelleme, GPO güvenlik filtreleme " +
        "ve WMI filtreleri değerlendirilmez; sonuçlar bir başlangıç noktasıdır ve doğrulanmalıdır.";

    private static string Md(string? s) => (s ?? "").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");

    public static string Markdown(Analysis a, IReadOnlyList<AttackPath> paths)
    {
        var g = a.Graph;
        var sb = new StringBuilder();
        sb.AppendLine($"# Crypton PathFinder raporu — {Md(g.DomainName)}");
        sb.AppendLine();
        sb.AppendLine($"> {SensitivityNote}");
        if (g.IsDemo) sb.AppendLine(">\n> **DEMO VERİSİ — sentetik; gerçek bir etki alanı değildir.**");
        sb.AppendLine();
        sb.AppendLine($"- Veri toplama: {g.CollectedUtc:yyyy-MM-dd HH:mm} UTC (salt okunur LDAP)");
        sb.AppendLine($"- Düğüm: {g.Nodes.Count}, ilişki: {g.Edges.Count}, yüksek değerli hedef: {a.Targets.Count}");
        sb.AppendLine($"- Ayrıcalıksız ilkeden Domain Admins'e yol: **{(a.HasLowPrivPathToDomainAdmins() ? "VAR" : "yok")}**");
        sb.AppendLine($"- Listelenen saldırı yolu: {paths.Count}, riskli ilke: {a.RiskyPrincipals.Count}");
        sb.AppendLine();
        sb.AppendLine("## Yüksek değerli hedefler");
        sb.AppendLine();
        sb.AppendLine("| Hedef | Neden | Ulaşabilen ayrıcalıksız ilke | En kısa yol |");
        sb.AppendLine("|---|---|---|---|");
        foreach (var t in a.TargetSummaries)
            sb.AppendLine($"| {Md(t.Node.Name)} | {Md(t.Node.HvtReason)} | {t.ReachingNonAdmin} | {(t.ShortestNonAdminHops is { } h ? h + " adım" : "—")} |");
        sb.AppendLine();
        sb.AppendLine("## En riskli ayrıcalıksız ilkeler");
        sb.AppendLine();
        sb.AppendLine("| İlke | Tür | Ulaşılan hedef | En kısa | Bayraklar |");
        sb.AppendLine("|---|---|---|---|---|");
        foreach (var r in a.RiskyPrincipals.Take(50))
            sb.AppendLine($"| {Md(r.Node.Name)} | {r.Node.KindText} | {r.ReachableTargets} | {r.ShortestHops} | {Md(r.Node.FlagsText)} |");
        sb.AppendLine();
        sb.AppendLine("## Saldırı yolları ve düzeltmeler");
        var i = 0;
        foreach (var p in paths)
        {
            sb.AppendLine();
            sb.AppendLine($"### {++i}. [{p.Severity}] {Md(p.Start.Name)} → {Md(p.Target.Name)} ({p.Hops} adım)");
            sb.AppendLine();
            sb.AppendLine($"`{Md(p.ChainText)}`");
            sb.AppendLine();
            var k = 0;
            foreach (var s in p.Steps)
            {
                sb.AppendLine($"{++k}. **{Md(s.From.Name)}** —[{Md(s.Info.Label)}]→ **{Md(s.To.Name)}**{(s.Info.Mitre != "—" ? $" (MITRE {s.Info.Mitre})" : "")}");
                sb.AppendLine($"   - Neden risk: {Md(s.Info.Explanation)}");
                sb.AppendLine($"   - Düzeltme: {Md(s.Info.Remediation)}");
            }
        }
        sb.AppendLine();
        sb.AppendLine("## Sınırlamalar");
        sb.AppendLine();
        sb.AppendLine(Limits);
        return sb.ToString();
    }

    private static string H(string? s) => WebUtility.HtmlEncode(s ?? "");

    public static string Html(Analysis a, IReadOnlyList<AttackPath> paths)
    {
        var g = a.Graph;
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\">");
        sb.Append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">");
        sb.Append($"<title>Crypton PathFinder — {H(g.DomainName)}</title><style>");
        sb.Append("body{font-family:Segoe UI,Arial,sans-serif;background:#121315;color:#E6E8EC;margin:32px;max-width:1100px}");
        sb.Append("h1,h2,h3{font-weight:600}h2{border-bottom:1px solid #30333A;padding-bottom:6px;margin-top:32px}");
        sb.Append("table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #30333A;padding:6px 8px;text-align:left}th{color:#9CA1AA}");
        sb.Append(".note{background:#2B2E33;padding:10px 14px;border-left:3px solid #FF8A3D}.demo{color:#FF6B5E;font-weight:bold}");
        sb.Append(".path{background:#1A1B1E;border:1px solid #30333A;border-radius:6px;padding:12px 16px;margin:12px 0}");
        sb.Append(".chain{font-family:Consolas,monospace;color:#FFB27A}.sev-Kritik{color:#FF4D4D}.sev-Yüksek{color:#FF8A3D}.dim{color:#9CA1AA}");
        sb.Append("</style></head><body>");
        sb.Append($"<h1>Crypton PathFinder raporu — {H(g.DomainName)}</h1>");
        sb.Append($"<p class=\"note\">{H(SensitivityNote)}</p>");
        if (g.IsDemo) sb.Append("<p class=\"demo\">DEMO VERİSİ — sentetik; gerçek bir etki alanı değildir.</p>");
        sb.Append("<ul>");
        sb.Append($"<li>Veri toplama: {g.CollectedUtc:yyyy-MM-dd HH:mm} UTC (salt okunur LDAP)</li>");
        sb.Append($"<li>Düğüm: {g.Nodes.Count}, ilişki: {g.Edges.Count}, yüksek değerli hedef: {a.Targets.Count}</li>");
        sb.Append($"<li>Ayrıcalıksız ilkeden Domain Admins'e yol: <b>{(a.HasLowPrivPathToDomainAdmins() ? "VAR" : "yok")}</b></li>");
        sb.Append($"<li>Listelenen saldırı yolu: {paths.Count}, riskli ilke: {a.RiskyPrincipals.Count}</li></ul>");
        sb.Append("<h2>Yüksek değerli hedefler</h2><table><tr><th>Hedef</th><th>Neden</th><th>Ulaşabilen ayrıcalıksız ilke</th><th>En kısa yol</th></tr>");
        foreach (var t in a.TargetSummaries)
            sb.Append($"<tr><td>{H(t.Node.Name)}</td><td>{H(t.Node.HvtReason)}</td><td>{t.ReachingNonAdmin}</td><td>{(t.ShortestNonAdminHops is { } h ? h + " adım" : "—")}</td></tr>");
        sb.Append("</table><h2>En riskli ayrıcalıksız ilkeler</h2><table><tr><th>İlke</th><th>Tür</th><th>Ulaşılan hedef</th><th>En kısa</th><th>Bayraklar</th></tr>");
        foreach (var r in a.RiskyPrincipals.Take(50))
            sb.Append($"<tr><td>{H(r.Node.Name)}</td><td>{H(r.Node.KindText)}</td><td>{r.ReachableTargets}</td><td>{r.ShortestHops}</td><td>{H(r.Node.FlagsText)}</td></tr>");
        sb.Append("</table><h2>Saldırı yolları ve düzeltmeler</h2>");
        var i = 0;
        foreach (var p in paths)
        {
            sb.Append($"<div class=\"path\"><h3><span class=\"sev-{p.Severity}\">[{p.Severity}]</span> {++i}. {H(p.Start.Name)} → {H(p.Target.Name)} <span class=\"dim\">({p.Hops} adım)</span></h3>");
            sb.Append($"<p class=\"chain\">{H(p.ChainText)}</p><ol>");
            foreach (var s in p.Steps)
            {
                sb.Append($"<li><b>{H(s.From.Name)}</b> —[{H(s.Info.Label)}]→ <b>{H(s.To.Name)}</b>{(s.Info.Mitre != "—" ? $" <span class=\"dim\">MITRE {H(s.Info.Mitre)}</span>" : "")}");
                sb.Append($"<br><span class=\"dim\">Neden risk:</span> {H(s.Info.Explanation)}<br><span class=\"dim\">Düzeltme:</span> {H(s.Info.Remediation)}</li>");
            }
            sb.Append("</ol></div>");
        }
        sb.Append($"<h2>Sınırlamalar</h2><p class=\"dim\">{H(Limits)}</p></body></html>");
        return sb.ToString();
    }

    /// <summary>Uzantıya göre rapor içeriği (.md, .html/.htm, .csv).</summary>
    public static string ForPath(string path, Analysis a, IReadOnlyList<AttackPath> paths) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".html" or ".htm" => Html(a, paths),
        ".csv" => Csv.Paths(paths),
        _ => Markdown(a, paths),
    };

    public static void Save(string path, string content)
    {
        var full = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        // Excel'in Türkçe karakterleri doğru açması için UTF-8 BOM.
        File.WriteAllText(full, content, new UTF8Encoding(true));
    }
}
