using System.Collections.ObjectModel;
using Crypton.App.Mvvm;
using Crypton.App.Services;
using Crypton.PathFinder.Core;
using Microsoft.Win32;

namespace Crypton.App.ViewModels;

public sealed record StartOption(StartMode Mode, string Label)
{
    public override string ToString() => Label;
}

public sealed record TargetOption(int? Index, string Label)
{
    public override string ToString() => Label;
}

public sealed class StepItem
{
    public required int Number { get; init; }
    public required PathStep Step { get; init; }
    public string From => Step.From.Name;
    public string To => Step.To.Name;
    public string FromKind => Step.From.KindText;
    public string ToKind => Step.To.KindText;
    public string Label => Step.Info.Label;
    public string? Mitre => Step.Info.Mitre == "—" ? null : Step.Info.Mitre;
    public string FromIcon => KindIcons.For(Step.From.Kind);
    public string Explanation => Step.Info.Explanation;
    public string Remediation => Step.Info.Remediation;
    public string? Detail => Step.Edge.Detail;
    public string ToFlags => Step.To.FlagsText;
    public string ToIcon => KindIcons.For(Step.To.Kind);
}

public sealed class PathItem
{
    public required AttackPath Path { get; init; }
    public Severity Severity => Path.Severity;
    public string Title => $"{Path.Start.Name}  →  {Path.Target.Name}";
    public string Subtitle => $"{Path.Hops} adım · {string.Join(", ", Path.Steps.Select(s => s.Info.Label).Distinct())}";
    public string StartFlags => Path.Start.FlagsText;
    public IReadOnlyList<StepItem> Steps => Path.Steps.Select((s, i) => new StepItem { Number = i + 1, Step = s }).ToList();
    public string StartIcon => KindIcons.For(Path.Start.Kind);
    public string SearchKey => (Path.ChainText + " " + Path.Target.HvtReason).ToLowerInvariant();
}

public sealed class ReacherItem
{
    public required DirNode Node { get; init; }
    public required AttackPath Path { get; init; }
    public string Name => Node.Name;
    public string Kind => Node.KindText;
    public int Hops => Path.Hops;
    public string Chain => Path.ChainText;
    public string Flags => Node.FlagsText;
}

public static class KindIcons
{
    public static string For(NodeKind k) => k switch
    {
        NodeKind.User => "\uE77B",
        NodeKind.Group => "\uE716",
        NodeKind.Computer => "\uE7F4",
        NodeKind.Gpo => "\uE8A5",
        NodeKind.Ou => "\uE8B7",
        NodeKind.Domain => "\uE774",
        _ => "\uE72E",
    };
}

public sealed class MainViewModel : ObservableObject
{
    private readonly string _dataDir;
    private readonly AppSettings _settings;
    private CancellationTokenSource? _cts;
    private Analysis? _analysis;

    public MainViewModel(string dataDir)
    {
        _dataDir = dataDir;
        _settings = AppSettings.Load(dataDir);
        _useCurrentDomain = _settings.UseCurrentDomain;
        _server = _settings.Server ?? "";
        _useLdaps = _settings.UseLdaps;
        _credStore = new CredentialStore(dataDir);
        _savedUser = _credStore.LoadUserName();
        _useAltCreds = _settings.UseAltCreds && _savedUser != null;
        _selectedStart = StartOptions[0];
        AnalyzeCommand = new AsyncCommand(_ => AnalyzeAsync(), _ => !IsBusy);
        EditCredentialCommand = new RelayCommand(() => EditCredential());
        LoadDemoCommand = new AsyncCommand(_ => RunAsync(new DemoDirectorySource()), _ => !IsBusy);
        CancelCommand = new RelayCommand(Cancel, () => IsBusy);
        ExportCsvCommand = new RelayCommand(() => Export("saldiri-yollari.csv", "CSV|*.csv", () => Csv.Paths(Paths.Select(p => p.Path))), () => HasResult);
        ExportMarkdownCommand = new RelayCommand(() => Export("pathfinder-rapor.md", "Markdown|*.md", () => ReportWriter.Markdown(_analysis!, Paths.Select(p => p.Path).ToList())), () => HasResult);
        ExportHtmlCommand = new RelayCommand(() => Export("pathfinder-rapor.html", "HTML|*.html", () => ReportWriter.Html(_analysis!, Paths.Select(p => p.Path).ToList())), () => HasResult);
        ExportTargetsCommand = new RelayCommand(() => Export("hedefler.csv", "CSV|*.csv", () => Csv.Targets(_analysis!.TargetSummaries)), () => HasResult);
        ExportRiskyCommand = new RelayCommand(() => Export("riskli-ilkeler.csv", "CSV|*.csv", () => Csv.Risky(Risky)), () => HasResult);
        ApplyPrincipalCommand = new RelayCommand(ApplyPrincipal, () => HasResult);
        ShowPathsForCommand = new RelayCommand(p => { if (p is RiskyPrincipal r) ShowPathsFor(r.Node); });
    }

    public AsyncCommand AnalyzeCommand { get; }
    public RelayCommand EditCredentialCommand { get; }
    public AsyncCommand LoadDemoCommand { get; }
    public RelayCommand CancelCommand { get; }
    public RelayCommand ExportCsvCommand { get; }
    public RelayCommand ExportMarkdownCommand { get; }
    public RelayCommand ExportHtmlCommand { get; }
    public RelayCommand ExportTargetsCommand { get; }
    public RelayCommand ExportRiskyCommand { get; }
    public RelayCommand ApplyPrincipalCommand { get; }
    public RelayCommand ShowPathsForCommand { get; }

    public FieldState ServerField { get; } = new();
    public FieldState PrincipalField { get; } = new();
    public string DataDir => _dataDir;

    private readonly CredentialStore _credStore;
    private string? _savedUser;
    private bool _useCurrentDomain, _useLdaps, _useAltCreds, _isBusy, _isDemo;
    private string _server, _status = "Bağlanıp analiz edin. Uygulama Active Directory'yi yalnızca okur.";
    public bool UseCurrentDomain { get => _useCurrentDomain; set { if (Set(ref _useCurrentDomain, value)) { ServerField.Clear(); SaveConnection(); } } }
    public string Server { get => _server; set { if (Set(ref _server, value)) { ServerField.Clear(); SaveConnection(); } } }
    public bool UseLdaps { get => _useLdaps; set { if (Set(ref _useLdaps, value)) SaveConnection(); } }
    public bool UseAltCreds
    {
        get => _useAltCreds;
        set
        {
            if (value == _useAltCreds) return;
            if (value && !_credStore.Exists && !EditCredential())
            {
                Raise(nameof(UseAltCreds));
                return;
            }
            Set(ref _useAltCreds, value);
            SaveConnection();
        }
    }
    public string? SavedUserName { get => _savedUser; private set { if (Set(ref _savedUser, value)) Raise(nameof(CredentialButtonText)); } }
    public string CredentialButtonText => SavedUserName is { } u ? $"{u} · Düzenle" : "Ayarla";
    public string Status { get => _status; set => Set(ref _status, value); }
    public bool IsBusy { get => _isBusy; private set => Set(ref _isBusy, value); }
    public bool IsDemo { get => _isDemo; private set => Set(ref _isDemo, value); }
    public bool HasResult => _analysis != null;

    // Özet
    public string DomainText => _analysis?.Graph.DomainName ?? "";
    public string StatsText => _analysis == null ? "" :
        $"{_analysis.Graph.Nodes.Count} düğüm · {_analysis.Graph.Edges.Count} ilişki · {_analysis.Targets.Count} yüksek değerli hedef · {_analysis.RiskyPrincipals.Count} riskli ilke";
    public string WarningsText => _analysis == null ? "" : string.Join("  ", _analysis.Graph.Warnings);

    // Yollar
    public IReadOnlyList<StartOption> StartOptions { get; } =
    [
        new(StartMode.BroadGroups, "Domain Users / Authenticated Users / Everyone"),
        new(StartMode.AllNonAdmin, "Tüm ayrıcalıksız ilkeler"),
        new(StartMode.Roastable, "Kerberoast / AS-REP edilebilir hesaplar"),
        new(StartMode.Single, "Seçili ilke"),
    ];
    private StartOption _selectedStart;
    public StartOption SelectedStart
    {
        get => _selectedStart;
        set { if (Set(ref _selectedStart, value)) { Raise(nameof(IsSingleStart)); RefreshPaths(); } }
    }
    public bool IsSingleStart => SelectedStart.Mode == StartMode.Single;
    private string _principalQuery = "";
    private int? _singlePrincipal;
    public string PrincipalQuery { get => _principalQuery; set { if (Set(ref _principalQuery, value)) PrincipalField.Clear(); } }

    public ObservableCollection<TargetOption> TargetOptions { get; } = [];
    private TargetOption? _selectedTargetOption;
    public TargetOption? SelectedTargetOption { get => _selectedTargetOption; set { if (Set(ref _selectedTargetOption, value)) RefreshPaths(); } }
    private string _search = "";
    public string SearchText { get => _search; set { if (Set(ref _search, value)) ApplySearch(); } }
    private List<PathItem> _allPaths = [];
    public ObservableCollection<PathItem> Paths { get; } = [];
    private PathItem? _selectedPath;
    public PathItem? SelectedPath { get => _selectedPath; set => Set(ref _selectedPath, value); }
    public string PathCountText => _allPaths.Count == Paths.Count ? $"{Paths.Count} yol" : $"{Paths.Count} / {_allPaths.Count} yol";
    public bool NoPaths => HasResult && Paths.Count == 0;

    // Hedefler
    public IReadOnlyList<TargetSummary> Targets => _analysis?.TargetSummaries ?? [];
    private TargetSummary? _selectedTarget;
    public TargetSummary? SelectedTarget
    {
        get => _selectedTarget;
        set
        {
            if (!Set(ref _selectedTarget, value)) return;
            Reachers = value == null || _analysis == null ? [] :
                _analysis.WhoCanReach(_analysis.Graph.IndexOf(value.Node.Id)!.Value).Take(500).Select(x => new ReacherItem { Node = x.Principal, Path = x.Path }).ToList();
        }
    }
    private IReadOnlyList<ReacherItem> _reachers = [];
    public IReadOnlyList<ReacherItem> Reachers { get => _reachers; private set => Set(ref _reachers, value); }

    // Riskli ilkeler
    private string _riskySearch = "";
    public string RiskySearch { get => _riskySearch; set { if (Set(ref _riskySearch, value)) Raise(nameof(Risky)); } }
    public IReadOnlyList<RiskyPrincipal> Risky => (_analysis?.RiskyPrincipals ?? []).Where(r =>
        string.IsNullOrWhiteSpace(RiskySearch) || (r.Node.Name + " " + r.TargetsText + " " + r.Node.FlagsText).Contains(RiskySearch.Trim(), StringComparison.OrdinalIgnoreCase)).ToList();

    private int _selectedTab;
    public int SelectedTab { get => _selectedTab; set => Set(ref _selectedTab, value); }

    private async Task AnalyzeAsync()
    {
        if (!UseCurrentDomain && string.IsNullOrWhiteSpace(Server)) { ServerField.Fail("DC veya etki alanı adı girin."); return; }
        if (!UseCurrentDomain && Server.Trim().Any(ch => char.IsWhiteSpace(ch) || ch is '(' or ')' or '*' or '\\' or '/'))
        { ServerField.Fail("Sunucu adı geçersiz karakter içeriyor."); return; }

        SavedCredential? cred = null;
        if (UseAltCreds)
        {
            cred = _credStore.Load();
            if (cred == null)
            {
                Dialogs.Info("Kimlik bilgisi", "Kayıtlı kimlik bilgisi okunamadı. Lütfen yeniden girin.", error: true);
                if (!EditCredential() || (cred = _credStore.Load()) == null) return;
            }
        }
        SaveConnection();
        try
        {
            var source = new LdapCollector(new LdapOptions
            {
                Server = UseCurrentDomain ? null : Server.Trim(),
                UseLdaps = UseLdaps,
                UserName = cred?.UserName,
                Password = cred?.Password,
            });
            await RunAsync(source);
        }
        finally
        {
            cred?.Dispose();
        }
    }

    /// <summary>Kimlik bilgisi penceresini açar; kayıt yapıldıysa true.</summary>
    private bool EditCredential()
    {
        var action = Dialogs.EditCredential(SavedUserName, _credStore.Exists, out var user, out var pwd);
        try
        {
            switch (action)
            {
                case Dialogs.CredentialAction.Save:
                    _credStore.Save(user, pwd);
                    SavedUserName = user;
                    if (!_useAltCreds) { _useAltCreds = true; Raise(nameof(UseAltCreds)); SaveConnection(); }
                    return true;
                case Dialogs.CredentialAction.Delete:
                    _credStore.Delete();
                    SavedUserName = null;
                    if (_useAltCreds) { _useAltCreds = false; Raise(nameof(UseAltCreds)); SaveConnection(); }
                    return false;
                default:
                    return false;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException or InvalidOperationException)
        {
            Dialogs.Info("Kimlik bilgisi", "Kimlik bilgisi kaydedilemedi: " + ex.Message, error: true);
            return false;
        }
        finally
        {
            pwd?.Dispose();
        }
    }

    private void SaveConnection()
    {
        _settings.UseCurrentDomain = UseCurrentDomain;
        _settings.Server = Server.Trim();
        _settings.UseLdaps = UseLdaps;
        _settings.UseAltCreds = UseAltCreds;
        _settings.UserName = null;
        try { _settings.Save(_dataDir); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private async Task RunAsync(IDirectorySource source)
    {
        _cts = new CancellationTokenSource();
        IsBusy = true;
        try
        {
            var progress = new Progress<string>(s => Status = s);
            var data = await source.LoadAsync(progress, _cts.Token);
            Status = "Saldırı grafiği oluşturuluyor ve yollar hesaplanıyor…";
            var analysis = await Task.Run(() => new Analysis(AttackGraph.Build(data)), _cts.Token);
            _analysis = analysis;
            IsDemo = data.IsDemo;
            TargetOptions.Clear();
            TargetOptions.Add(new TargetOption(null, "Tüm yüksek değerli hedefler"));
            foreach (var t in analysis.TargetSummaries)
                TargetOptions.Add(new TargetOption(analysis.Graph.IndexOf(t.Node.Id), $"{t.Node.Name} ({t.Node.HvtReason})"));
            _selectedTargetOption = TargetOptions[0];
            Raise(nameof(SelectedTargetOption));
            _singlePrincipal = null;
            RefreshPaths();
            foreach (var n in new[] { nameof(HasResult), nameof(DomainText), nameof(StatsText),
                         nameof(WarningsText), nameof(Targets), nameof(Risky) }) Raise(n);
            SelectedTarget = analysis.TargetSummaries.FirstOrDefault();
            Status = $"Analiz tamamlandı: {data.DomainName}{(data.IsDemo ? " — DEMO VERİSİ (sentetik)" : "")} · {DateTime.Now:HH:mm}";
        }
        catch (OperationCanceledException) { Status = "Analiz iptal edildi."; }
        catch (Exception ex) { Status = "Hata: " + AdErrors.ToTurkish(ex); }
        finally
        {
            IsBusy = false;
            _cts.Dispose();
            _cts = null;
            System.Windows.Input.CommandManager.InvalidateRequerySuggested();
        }
    }

    public void Cancel()
    {
        try { _cts?.Cancel(); } catch (ObjectDisposedException) { }
    }

    private void RefreshPaths()
    {
        if (_analysis == null) return;
        var starts = _analysis.StartSet(SelectedStart.Mode, _singlePrincipal);
        _allPaths = _analysis.FindPaths(starts, SelectedTargetOption?.Index).Select(p => new PathItem { Path = p }).ToList();
        ApplySearch();
    }

    private void ApplySearch()
    {
        var q = SearchText.Trim().ToLowerInvariant();
        Paths.Clear();
        foreach (var p in _allPaths.Where(p => q.Length == 0 || p.SearchKey.Contains(q))) Paths.Add(p);
        SelectedPath = Paths.FirstOrDefault();
        Raise(nameof(PathCountText));
        Raise(nameof(NoPaths));
    }

    private void ApplyPrincipal()
    {
        if (_analysis == null) return;
        var q = PrincipalQuery.Trim();
        if (q.Length == 0) { PrincipalField.Fail("Bir ilke adı girin."); return; }
        var nodes = _analysis.Graph.Nodes;
        var exact = Enumerable.Range(0, nodes.Count).Where(i => nodes[i].IsPrincipal && nodes[i].Name.Equals(q, StringComparison.OrdinalIgnoreCase)).ToList();
        var matches = exact.Count > 0 ? exact
            : Enumerable.Range(0, nodes.Count).Where(i => nodes[i].IsPrincipal && nodes[i].Name.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();
        if (matches.Count == 0) { PrincipalField.Fail("Bu adla bir kullanıcı, grup veya bilgisayar bulunamadı."); return; }
        if (matches.Count > 1) { PrincipalField.Fail($"{matches.Count} eşleşme var; tam adı girin (ör. {nodes[matches[0]].Name})."); return; }
        SelectPrincipal(matches[0]);
    }

    private void SelectPrincipal(int index)
    {
        _singlePrincipal = index;
        _principalQuery = _analysis!.Graph.Nodes[index].Name;
        Raise(nameof(PrincipalQuery));
        PrincipalField.Clear();
        if (SelectedStart.Mode != StartMode.Single) { _selectedStart = StartOptions[3]; Raise(nameof(SelectedStart)); Raise(nameof(IsSingleStart)); }
        RefreshPaths();
    }

    private void ShowPathsFor(DirNode node)
    {
        if (_analysis?.Graph.IndexOf(node.Id) is not { } i) return;
        _selectedTargetOption = TargetOptions.FirstOrDefault();
        Raise(nameof(SelectedTargetOption));
        SelectPrincipal(i);
        SelectedTab = 0;
    }

    private void Export(string defaultName, string filter, Func<string> content)
    {
        if (_analysis == null) return;
        var dlg = new SaveFileDialog { FileName = defaultName, Filter = filter, AddExtension = true };
        if (dlg.ShowDialog() != true) return;
        ReportWriter.Save(dlg.FileName, content());
        Status = $"Kaydedildi: {dlg.FileName} — dosya hassas bilgi içerir, erişimi kısıtlı bir yerde saklayın.";
    }
}
