using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using KomutaTestApp.Shop;
using KomutaTestApp.Telemetry;

namespace KomutaTestApp.Security;

/// <summary>What this container can do, read once per request (cheap file reads).</summary>
public static class SecurityEnvironment
{
    private static readonly string[] CapabilityNames =
    [
        "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP",
        "LINUX_IMMUTABLE", "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER",
        "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_NICE",
        "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE", "AUDIT_CONTROL", "SETFCAP",
        "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF",
        "CHECKPOINT_RESTORE",
    ];

    public static string[] Tools { get; } =
    [
        "/bin/sh", "/bin/bash", "/bin/nc", "/usr/bin/socat", "/usr/bin/nmap", "/usr/bin/curl", "/usr/bin/wget",
        "/usr/bin/apt-get", "/usr/bin/dpkg", "/usr/bin/ssh", "/usr/bin/scp", "/bin/mount", "/usr/bin/unshare",
        "/bin/chmod", "/bin/sleep",
    ];

    public static object Snapshot()
    {
        var status = ReadStatus();
        var uid = status.TryGetValue("Uid", out var uidLine) ? uidLine.Split('\t', ' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() : null;
        var caps = status.TryGetValue("CapEff", out var capHex) ? DecodeCaps(capHex) : [];
        return new
        {
            linux = OperatingSystem.IsLinux(),
            uid,
            root = IsRoot,
            capabilities = caps,
            noNewPrivileges = status.TryGetValue("NoNewPrivs", out var nnp) ? nnp.Trim() == "1" : (bool?)null,
            seccomp = status.TryGetValue("Seccomp", out var seccomp) ? seccomp.Trim() switch { "0" => "off", "1" => "strict", "2" => "filter", _ => seccomp.Trim() } : null,
            readOnlyRoot = ReadOnlyRoot(),
            isolation = Isolation(),
            serviceAccountToken = File.Exists(SecurityCatalog.SaToken),
            honeyFiles = HoneyFiles().Count,
            tools = Tools.ToDictionary(t => t, File.Exists),
        };
    }

    public static bool IsRoot =>
        ReadStatus().TryGetValue("Uid", out var line) && line.Split('\t', ' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() == "0";

    /// <summary>
    /// "vm" when the kernel command line looks like a sandbox VM's (Kata Containers),
    /// "host" otherwise. A heuristic: the console says so.
    /// </summary>
    public static string Isolation()
    {
        if (!OperatingSystem.IsLinux()) return "unknown";
        try
        {
            var cmdline = File.ReadAllText("/proc/cmdline");
            return cmdline.Contains("kata", StringComparison.OrdinalIgnoreCase) || cmdline.Contains("agent.", StringComparison.Ordinal)
                ? "vm"
                : "host";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return "unknown";
        }
    }

    public static List<string> HoneyFiles()
    {
        var files = new List<string>();
        if (AppInfo.Env("HONEY_PATH") is { } configured && File.Exists(configured)) files.Add(configured);
        try
        {
            if (Directory.Exists(SecurityCatalog.HoneyRoot))
                files.AddRange(Directory.EnumerateFiles(SecurityCatalog.HoneyRoot, "*", SearchOption.AllDirectories).Take(20));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Unreadable: the scenario reports it when it tries.
        }
        return files.Distinct().ToList();
    }

    /// <summary>The needs of a scenario this container does not meet.</summary>
    public static List<string> Missing(SecurityScenario scenario)
    {
        var missing = new List<string>();
        foreach (var need in scenario.Needs)
        {
            var met = need switch
            {
                "root" => IsRoot,
                "sa-token" => File.Exists(SecurityCatalog.SaToken),
                "honey-path" => HoneyFiles().Count > 0,
                _ when need.StartsWith("tool:", StringComparison.Ordinal) => File.Exists(need[5..]),
                _ => true,
            };
            if (!met) missing.Add(need);
        }
        return missing;
    }

    private static Dictionary<string, string> ReadStatus()
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!OperatingSystem.IsLinux()) return values;
        try
        {
            foreach (var line in File.ReadLines("/proc/self/status"))
            {
                var colon = line.IndexOf(':');
                if (colon > 0) values[line[..colon]] = line[(colon + 1)..].Trim();
            }
        }
        catch (IOException)
        {
        }
        return values;
    }

    private static List<string> DecodeCaps(string hex)
    {
        if (!ulong.TryParse(hex, System.Globalization.NumberStyles.HexNumber, null, out var mask)) return [];
        var names = new List<string>();
        for (var bit = 0; bit < CapabilityNames.Length; bit++)
            if ((mask & (1UL << bit)) != 0) names.Add(CapabilityNames[bit]);
        return names;
    }

    private static bool? ReadOnlyRoot()
    {
        if (!OperatingSystem.IsLinux()) return null;
        try
        {
            foreach (var line in File.ReadLines("/proc/self/mounts"))
            {
                var parts = line.Split(' ');
                if (parts.Length > 3 && parts[1] == "/") return parts[3].Split(',').Contains("ro");
            }
        }
        catch (IOException)
        {
        }
        return null;
    }
}

public sealed record SecurityRunResult(
    string Scenario,
    string Group,
    string Verdict,
    DateTimeOffset StartedAt,
    long DurationMs,
    string? TraceId,
    List<string> Missing,
    List<ProbeStep> Steps);

/// <summary>Runs security scenarios, remembers the last result of each, and drives the egress flood.</summary>
public sealed class SecurityLab(SelfAddress self, ILogger<SecurityLab> logger)
{
    private readonly ConcurrentDictionary<string, SecurityRunResult> _last = new(StringComparer.OrdinalIgnoreCase);
    private readonly ScenarioContext _context = new(self);

    public IReadOnlyCollection<SecurityRunResult> LastResults => _last.Values.ToList();

    public async Task<SecurityRunResult> RunAsync(SecurityScenario scenario, CancellationToken ct)
    {
        var missing = SecurityEnvironment.Missing(scenario);
        var startedAt = DateTimeOffset.UtcNow;
        var watch = Stopwatch.StartNew();
        logger.Event(LogLevel.Warning, $"security scenario {scenario.Id} started",
            ("security.scenario", scenario.Id), ("security.group", scenario.Group), ("security.technique", scenario.Technique),
            ("security.missing", string.Join(',', missing)));

        List<ProbeStep> steps;
        try
        {
            steps = await scenario.Run(_context, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            steps = [new ProbeStep("run", Verdict.Error, Probe.Trim(ex.Message), watch.ElapsedMilliseconds)];
        }

        foreach (var step in steps)
        {
            logger.Event(step.Verdict == Verdict.Allowed ? LogLevel.Warning : LogLevel.Information,
                $"security probe {step.VerdictName}: {step.Action}",
                ("security.scenario", scenario.Id), ("security.action", step.Action),
                ("security.verdict", step.VerdictName), ("security.detail", step.Detail));
        }

        var result = new SecurityRunResult(scenario.Id, scenario.Group, Summarize(steps), startedAt, watch.ElapsedMilliseconds,
            Activity.Current?.TraceId.ToString(), missing, steps);
        _last[scenario.Id] = result;
        return result;
    }

    /// <summary>allowed if any attempt got through, else the most telling refusal.</summary>
    private static string Summarize(List<ProbeStep> steps)
    {
        if (steps.Count == 0) return "skipped";
        if (steps.Any(s => s.Verdict == Verdict.Allowed)) return steps.All(s => s.Verdict == Verdict.Allowed) ? "allowed" : "partial";
        if (steps.Any(s => s.Verdict == Verdict.Denied)) return "denied";
        return steps.All(s => s.Verdict == Verdict.Skipped) ? "skipped" : "error";
    }

    // ── egress flood ─────────────────────────────────────────────────────────

    public const int MaxRate = 200;
    public const int MaxDurationSec = 1800;

    private readonly Lock _floodLock = new();
    private CancellationTokenSource? _flood;
    private FloodState _floodState = FloodState.Idle;
    private long _opened;
    private long _failed;

    public sealed record FloodState(bool Running, string? Target, string? Reason, int Rate, int DurationSec, DateTimeOffset? StartedAt, DateTimeOffset? EndsAt)
    {
        public static FloodState Idle { get; } = new(false, null, null, 0, 0, null, null);
    }

    public object FloodSnapshot()
    {
        var state = _floodState;
        return new
        {
            state.Running, state.Target, state.Reason, state.Rate, state.DurationSec, state.StartedAt, state.EndsAt,
            opened = Interlocked.Read(ref _opened),
            failed = Interlocked.Read(ref _failed),
            maxRate = MaxRate,
            maxDurationSec = MaxDurationSec,
            detectionHint = "10,000+ new connections from one pod in 10 minutes",
        };
    }

    /// <summary>
    /// Opens a fresh TCP connection to this service's own cluster address at a fixed
    /// rate and closes it at once (no HTTP request, so no request spans). The target
    /// is never an outside host.
    /// </summary>
    public async Task<object> StartFloodAsync(int rate, int durationSec, CancellationToken ct)
    {
        rate = Math.Clamp(rate, 1, MaxRate);
        durationSec = Math.Clamp(durationSec, 10, MaxDurationSec);
        var (target, reason) = await ResolveFloodTargetAsync(ct);
        if (target is null)
        {
            lock (_floodLock) _floodState = FloodState.Idle with { Reason = reason };
            return FloodSnapshot();
        }

        CancellationTokenSource cts;
        lock (_floodLock)
        {
            _flood?.Cancel();
            _flood?.Dispose();
            cts = new CancellationTokenSource(TimeSpan.FromSeconds(durationSec));
            _flood = cts;
            Interlocked.Exchange(ref _opened, 0);
            Interlocked.Exchange(ref _failed, 0);
            var now = DateTimeOffset.UtcNow;
            _floodState = new FloodState(true, $"{target.Value.Host}:{target.Value.Port}", reason, rate, durationSec, now, now.AddSeconds(durationSec));
        }

        logger.Event(LogLevel.Warning, $"security egress flood started against {target.Value.Host}:{target.Value.Port}",
            ("security.scenario", "egress-flood"), ("flood.rate", rate), ("flood.duration_sec", durationSec));
        _ = Task.Run(() => FloodAsync(target.Value.Host, target.Value.Port, rate, cts), CancellationToken.None);
        return FloodSnapshot();
    }

    public object StopFlood()
    {
        lock (_floodLock)
        {
            _flood?.Cancel();
            _floodState = _floodState with { Running = false };
        }
        logger.Event(LogLevel.Information, "security egress flood stopped", ("security.scenario", "egress-flood"),
            ("flood.opened", Interlocked.Read(ref _opened)));
        return FloodSnapshot();
    }

    private async Task FloodAsync(string host, int port, int rate, CancellationTokenSource cts)
    {
        var ct = cts.Token;
        var gate = new SemaphoreSlim(Math.Max(8, Math.Min(rate, 64)));
        var interval = TimeSpan.FromSeconds(1.0 / rate);
        using var timer = new PeriodicTimer(interval < TimeSpan.FromMilliseconds(5) ? TimeSpan.FromMilliseconds(5) : interval);
        var perTick = Math.Max(1, (int)Math.Round(rate * Math.Max(interval.TotalSeconds, 0.005)));
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                for (var i = 0; i < perTick; i++)
                {
                    if (!gate.Wait(0)) break; // drop the tick when connections pile up
                    _ = OneConnectionAsync(host, port, gate, ct);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            lock (_floodLock)
            {
                if (ReferenceEquals(_flood, cts)) _floodState = _floodState with { Running = false };
            }
        }
    }

    private async Task OneConnectionAsync(string host, int port, SemaphoreSlim gate, CancellationToken ct)
    {
        try
        {
            using var client = new TcpClient { LingerState = new LingerOption(true, 0) };
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(3000);
            await client.ConnectAsync(host, port, timeout.Token);
            Interlocked.Increment(ref _opened);
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException)
        {
            if (!ct.IsCancellationRequested) Interlocked.Increment(ref _failed);
        }
        finally
        {
            gate.Release();
        }
    }

    private static async Task<((string Host, int Port)? Target, string Reason)> ResolveFloodTargetAsync(CancellationToken ct)
    {
        if (AppInfo.Env("FLOOD_TARGET") is { } configured)
        {
            var colon = configured.LastIndexOf(':');
            if (colon > 0 && int.TryParse(configured[(colon + 1)..], out var p))
                return ((configured[..colon], p), "FLOOD_TARGET");
        }

        var service = AppInfo.Env("FLOOD_SELF_SERVICE") ?? AppInfo.ServiceName;
        var ns = AppInfo.Env("POD_NAMESPACE")
                 ?? (AppInfo.ResourceAttributes.TryGetValue("k8s.namespace.name", out var fromOtel) ? fromOtel : null)
                 ?? ReadNamespaceFile();
        if (ns is null)
            return (null, "the pod's namespace is unknown: set POD_NAMESPACE or FLOOD_TARGET");

        foreach (var host in new[] { $"{service}-active", $"{service}-stable", service }.Select(n => $"{n}.{ns}.svc.cluster.local"))
        {
            try
            {
                if ((await Dns.GetHostAddressesAsync(host, ct)).Length == 0) continue;
            }
            catch (SocketException)
            {
                continue;
            }
            foreach (var port in new[] { 80, 8080 })
            {
                var probe = await Probe.ConnectAsync(host, port, 1500, ct);
                if (probe.Detail == "connected") return ((host, port), "the service's own cluster address");
            }
        }
        return (null, $"no cluster address of {service} in {ns} answers on port 80 or 8080");
    }

    private static string? ReadNamespaceFile()
    {
        try
        {
            return File.ReadAllText("/var/run/secrets/kubernetes.io/serviceaccount/namespace").Trim();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
