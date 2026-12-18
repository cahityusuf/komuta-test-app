using KomutaTestApp.Demo;
using KomutaTestApp.Security;
using KomutaTestApp.Shop;
using KomutaTestApp.Telemetry;
using Microsoft.Extensions.Logging.Console;

namespace KomutaTestApp;

public static class KomutaApp
{
    public static WebApplication Build(string[] args)
    {
        EnableAgentLogBridge();
        var builder = WebApplication.CreateBuilder(args);

        // JSON lines on stdout. The default providers stay: on Komuta the
        // OpenTelemetry agent adds its own logger provider at startup, and clearing
        // providers here would remove it.
        builder.Logging.AddConsoleFormatter<JsonLineFormatter, ConsoleFormatterOptions>();
        builder.Logging.AddConsole(options => options.FormatterName = JsonLineFormatter.Name);

        var services = builder.Services;
        services.AddSingleton<LiveFeed>();
        services.AddSingleton<RequestStats>();
        services.AddSingleton<TraceStore>();
        services.AddSingleton<LogStore>();
        services.AddSingleton<ILoggerProvider, LogStoreLoggerProvider>();

        services.AddSingleton<SelfAddress>();
        services.AddTransient<RequestIdHandler>();
        services.AddHttpClient(ShopClient.HttpClientName, client => client.Timeout = TimeSpan.FromSeconds(30))
            .AddHttpMessageHandler<RequestIdHandler>();
        services.AddSingleton<ShopClient>();
        services.AddSingleton<FaultInjector>();
        services.AddSingleton<OrderQueue>();
        services.AddSingleton<TrafficGenerator>();
        services.AddSingleton<ScenarioRunner>();
        services.AddSingleton<LoadLab>();
        services.AddSingleton<SecurityLab>();
        services.AddHostedService<OrderNotificationWorker>();
        services.AddHostedService<StatsPublisher>();

        var app = builder.Build();

        // Start listening for spans before the first request arrives.
        app.Services.GetRequiredService<TraceStore>();

        app.UseMiddleware<ObservabilityMiddleware>();
        app.UseDefaultFiles();
        app.UseStaticFiles(new StaticFileOptions
        {
            OnPrepareResponse = ctx => ctx.Context.Response.Headers.CacheControl = "no-cache",
        });

        app.MapShop();
        app.MapDemo();
        app.MapSecurity();

        var lifetime = app.Lifetime;
        var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("KomutaTestApp.Startup");
        lifetime.ApplicationStarted.Register(() =>
        {
            var agentActive = AgentInfo.Active;
            logger.Event(LogLevel.Information, $"{AppInfo.ServiceName} {AppInfo.Version} started on {AppInfo.Runtime}",
                ("instance", AppInfo.Instance),
                ("otel.mode", agentActive ? "komuta-auto" : "local"),
                ("otel.custom_source", AppTelemetry.SourceName),
                ("otel.custom_source_reason", AppTelemetry.SourceReason),
                ("otel.exported_sources", string.Join(',', AgentInfo.ExportedSources)));
        });
        lifetime.ApplicationStopping.Register(() => logger.Event(LogLevel.Information, "shutting down"));

        return app;
    }

    /// <summary>
    /// The OpenTelemetry .NET agent exports ILogger records over OTLP through an
    /// ASP.NET Core hosting-startup assembly that ships with the agent. When the
    /// platform injects the agent without naming that assembly, turn it on here, and
    /// only when the agent and the assembly are really present (otherwise startup
    /// would fail to load it).
    /// </summary>
    private static void EnableAgentLogBridge()
    {
        const string variable = "ASPNETCORE_HOSTINGSTARTUPASSEMBLIES";
        const string bootstrapper = "OpenTelemetry.AutoInstrumentation.AspNetCoreBootstrapper";
        // Only with the CLR profiler: without it the agent cannot resolve the
        // bootstrapper assembly and ASP.NET Core logs a startup failure.
        var home = AgentInfo.Home;
        if (home is null || AppInfo.Env("CORECLR_ENABLE_PROFILING") != "1") return;
        if (!File.Exists(Path.Combine(home, "net", bootstrapper + ".dll"))) return;

        var current = AppInfo.Env(variable);
        if (current?.Split(';').Contains(bootstrapper) == true) return;
        Environment.SetEnvironmentVariable(variable, current is null ? bootstrapper : $"{current};{bootstrapper}");
    }
}

public static class Program
{
    public static void Main(string[] args) => KomutaApp.Build(args).Run();
}
