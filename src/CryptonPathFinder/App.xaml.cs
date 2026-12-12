using System.Runtime.InteropServices;
using System.Windows;
using Crypton.App.Mvvm;
using Crypton.App.Services;
using Crypton.App.ViewModels;
using Crypton.PathFinder.Core;

namespace Crypton.App;

public partial class App : Application
{
    private MainViewModel? _vm;

    [DllImport("kernel32.dll")]
    private static extern bool AttachConsole(int pid);

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args.Length > 0)
        {
            AttachConsole(-1);
            Console.WriteLine();
            Shutdown(Cli.Run(e.Args, Console.Out, Console.Error));
            return;
        }

        // Hata ayrıntıları diske veya ağa yazılmaz; kullanıcıya yalnızca Türkçe özet gösterilir.
        DispatcherUnhandledException += (_, args) =>
        {
            args.Handled = true;
            Dialogs.Info("Hata", AdErrors.ToTurkish(args.Exception), error: true);
        };
        AsyncCommand.ErrorHandler = ex => Dialogs.Info("Hata", AdErrors.ToTurkish(ex), error: true);

        _vm = new MainViewModel(AppSettings.DataDir());
        var window = new MainWindow { DataContext = _vm };
        MainWindow = window;
        window.Closing += (_, _) => _vm.Cancel();
        window.Show();
        // Ekran görüntüsü / sunum için sentetik veri; arayüzde açıkça "DEMO VERİSİ" olarak işaretlenir.
        if (Environment.GetEnvironmentVariable("CRYPTON_PF_DEMO") == "1") _vm.LoadDemoCommand.Execute(null);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        base.OnExit(e);
        // Arka planda süren LDAP araması varsa süreç kalmasın.
        Environment.Exit(e.ApplicationExitCode);
    }
}
