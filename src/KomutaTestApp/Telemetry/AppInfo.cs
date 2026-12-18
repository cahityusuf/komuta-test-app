using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;

namespace KomutaTestApp.Telemetry;

/// <summary>
/// Identity of this process as Komuta (and the demo console) sees it, read once
/// from the environment the platform injects.
/// </summary>
public static class AppInfo
{
    public const string DefaultServiceName = "komuta-test-app";

    public static readonly DateTimeOffset StartedAt = DateTimeOffset.UtcNow;

    public static string Version { get; } =
        Env("APP_VERSION")
        ?? typeof(AppInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0]
        ?? "dev";

    public static IReadOnlyDictionary<string, string> ResourceAttributes { get; } = ParseResourceAttributes(Env("OTEL_RESOURCE_ATTRIBUTES"));

    public static string ServiceName { get; } =
        Env("OTEL_SERVICE_NAME")
        ?? ResourceAttributes.GetValueOrDefault("service.name")
        ?? DefaultServiceName;

    /// <summary>Komuta service id, used to build console deep links.</summary>
    public static string? ServiceId { get; } =
        Env("KOMUTA_SERVICE_ID") ?? ResourceAttributes.GetValueOrDefault("komuta.service_id");

    public static string ConsoleUrl { get; } = (Env("KOMUTA_CONSOLE_URL") ?? "https://console.komuta.io").TrimEnd('/');

    public static string Instance { get; } = Env("HOSTNAME") ?? Environment.MachineName;

    public static string Runtime { get; } = RuntimeInformation.FrameworkDescription;

    internal static string? Env(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }

    internal static IReadOnlyDictionary<string, string> ParseResourceAttributes(string? raw)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(raw)) return result;
        foreach (var pair in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = pair.IndexOf('=');
            if (eq <= 0) continue;
            var key = pair[..eq].Trim();
            var value = Uri.UnescapeDataString(pair[(eq + 1)..].Trim());
            if (key.Length > 0 && value.Length > 0) result[key] = value;
        }
        return result;
    }
}

/// <summary>
/// The OpenTelemetry .NET agent as this process sees it. On Komuta the agent is
/// injected at deploy time; nothing in the app configures it.
/// </summary>
public static class AgentInfo
{
    public const string AdditionalSourcesVariable = "OTEL_DOTNET_AUTO_TRACES_ADDITIONAL_SOURCES";
    private const string StartupHookFile = "OpenTelemetry.AutoInstrumentation.StartupHook.dll";

    /// <summary>
    /// The agent's install directory: OTEL_DOTNET_AUTO_HOME when set, otherwise
    /// derived from the startup hook path (&lt;home&gt;/net/&lt;hook&gt;.dll).
    /// </summary>
    public static string? Home { get; } = ResolveHome(
        AppInfo.Env("OTEL_DOTNET_AUTO_HOME"), AppInfo.Env("DOTNET_STARTUP_HOOKS"));

    /// <summary>
    /// True when the agent is loaded into this process. Any one signal is enough:
    /// the profiler switch, the agent's startup hook, or its assemblies in the
    /// AppDomain. Installs differ in which of these they set.
    /// </summary>
    public static bool Active =>
        (AppInfo.Env("CORECLR_ENABLE_PROFILING") == "1" && AppInfo.Env("OTEL_DOTNET_AUTO_HOME") is not null)
        || (AppInfo.Env("DOTNET_STARTUP_HOOKS")?.Contains("OpenTelemetry.AutoInstrumentation", StringComparison.Ordinal) ?? false)
        || AppDomain.CurrentDomain.GetAssemblies().Any(a =>
            a.GetName().Name?.StartsWith("OpenTelemetry.AutoInstrumentation", StringComparison.Ordinal) == true);

    /// <summary>Activity sources the agent exports besides its own instrumentations.</summary>
    public static IReadOnlyList<string> ExportedSources { get; } = ParseSources(AppInfo.Env(AdditionalSourcesVariable));

    /// <summary>
    /// Names of the agent-related variables present in the process, values left out
    /// (some, like OTLP headers, can carry credentials).
    /// </summary>
    public static IReadOnlyList<string> SignalNames() =>
        Environment.GetEnvironmentVariables().Keys.Cast<string>()
            .Where(k => k.StartsWith("OTEL_", StringComparison.Ordinal)
                        || k.StartsWith("CORECLR_", StringComparison.Ordinal)
                        || k is "DOTNET_STARTUP_HOOKS" or "DOTNET_ADDITIONAL_DEPS" or "DOTNET_SHARED_STORE"
                            or "ASPNETCORE_HOSTINGSTARTUPASSEMBLIES")
            .Order(StringComparer.Ordinal)
            .ToList();

    internal static string? ResolveHome(string? autoHome, string? startupHooks)
    {
        if (autoHome is not null) return autoHome;
        if (startupHooks is null) return null;
        var hook = startupHooks.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .FirstOrDefault(h => h.EndsWith(StartupHookFile, StringComparison.Ordinal));
        var netDir = hook is null ? null : Path.GetDirectoryName(hook);
        return netDir is null ? null : Path.GetDirectoryName(netDir);
    }

    internal static IReadOnlyList<string> ParseSources(string? raw) =>
        string.IsNullOrWhiteSpace(raw)
            ? []
            : raw.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

    internal static bool IsExported(IReadOnlyList<string> exported, string source) =>
        exported.Any(s => string.Equals(s, source, StringComparison.Ordinal)
                          || (s.EndsWith('*') && source.StartsWith(s.TrimEnd('*'), StringComparison.Ordinal)));
}

/// <summary>What the demo console reports about trace export.</summary>
public static class InstrumentationStatus
{
    public static object Snapshot()
    {
        var agentActive = AgentInfo.Active;
        var endpoint = AppInfo.Env("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") ?? AppInfo.Env("OTEL_EXPORTER_OTLP_ENDPOINT");
        var customSpans = AgentInfo.IsExported(AgentInfo.ExportedSources, AppTelemetry.SourceName);

        return new
        {
            mode = agentActive ? "komuta-auto" : "local",
            agentActive,
            exporterConfigured = endpoint is not null,
            exporterHost = HostOnly(endpoint),
            customSpansExported = agentActive && customSpans,
            customSource = AppTelemetry.SourceName,
            customSourceReason = AppTelemetry.SourceReason,
            exportedSources = AgentInfo.ExportedSources,
            agentSignals = AgentInfo.SignalNames(),
            tracesExporter = AppInfo.Env("OTEL_TRACES_EXPORTER") ?? (agentActive ? "otlp" : null),
            logsExporter = AppInfo.Env("OTEL_LOGS_EXPORTER"),
            sampler = AppInfo.Env("OTEL_TRACES_SAMPLER"),
            propagators = AppInfo.Env("OTEL_PROPAGATORS"),
        };
    }

    private static string? HostOnly(string? endpoint) =>
        endpoint is not null && Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) ? uri.Host : null;
}

/// <summary>The single custom ActivitySource of the app.</summary>
public static class AppTelemetry
{
    public const string PreferredSourceName = "KomutaTestApp";

    /// <summary>
    /// The source the app's own spans are created on. The agent exports only the
    /// sources listed in OTEL_DOTNET_AUTO_TRACES_ADDITIONAL_SOURCES; when an install
    /// fixes that list (and a service-level value cannot extend it), the app uses a
    /// source the agent already exports so its spans still reach the trace backend.
    /// KOMUTA_DEMO_TRACE_SOURCE overrides the choice.
    /// </summary>
    public static string SourceName { get; }

    public static string SourceReason { get; }

    public static readonly ActivitySource Source;

    static AppTelemetry()
    {
        // SourceName is assigned before the source is built: the ActivitySource
        // constructor asks every listener about it, and the demo's own listener
        // (TraceStore) matches on this name.
        (SourceName, SourceReason) = ChooseSource(AppInfo.Env("KOMUTA_DEMO_TRACE_SOURCE"), AgentInfo.ExportedSources);
        Source = new ActivitySource(SourceName, AppInfo.Version);
    }

    internal static (string Name, string Reason) ChooseSource(string? overrideName, IReadOnlyList<string> exported)
    {
        if (overrideName is not null) return (overrideName, "override");
        if (exported.Count == 0) return (PreferredSourceName, "default");
        if (AgentInfo.IsExported(exported, PreferredSourceName)) return (PreferredSourceName, "listed");
        var concrete = exported.Where(s => !s.Contains('*')).ToList();
        var pick = concrete.FirstOrDefault(s => s.StartsWith("Komuta", StringComparison.OrdinalIgnoreCase))
                   ?? concrete.FirstOrDefault();
        return pick is null ? (PreferredSourceName, "default") : (pick, "adopted");
    }
}
