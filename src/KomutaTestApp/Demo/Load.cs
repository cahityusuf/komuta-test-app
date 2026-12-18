using System.Diagnostics;
using KomutaTestApp.Shop;
using KomutaTestApp.Telemetry;

namespace KomutaTestApp.Demo;

public sealed record BurstRequest(int? Count, int? Concurrency, double? ErrorRate, double? SlowRate);

/// <summary>Short load bursts and resource pressure for the metrics part of the demo.</summary>
public sealed class LoadLab(ScenarioRunner runner, ILogger<LoadLab> logger)
{
    private readonly Lock _gate = new();
    private CancellationTokenSource? _cpu;
    private int _cpuWorkers;
    private DateTimeOffset? _cpuUntil;
    private readonly List<byte[]> _held = [];
    private DateTimeOffset? _memoryUntil;
    private CancellationTokenSource? _memoryRelease;

    // ── burst ────────────────────────────────────────────────────────────────

    public async Task<object> BurstAsync(BurstRequest request, CancellationToken ct)
    {
        var count = Math.Clamp(request.Count ?? 60, 1, 300);
        var concurrency = Math.Clamp(request.Concurrency ?? 8, 1, 32);
        var errorRate = Math.Clamp(request.ErrorRate ?? 0.15, 0, 1);
        var slowRate = Math.Clamp(request.SlowRate ?? 0.1, 0, 1);

        logger.Event(LogLevel.Information, $"load burst started: {count} orders, concurrency {concurrency}",
            ("burst.count", count), ("burst.concurrency", concurrency), ("burst.error_rate", errorRate), ("burst.slow_rate", slowRate));

        var results = new System.Collections.Concurrent.ConcurrentBag<ScenarioResult>();
        var started = Stopwatch.GetTimestamp();
        await Parallel.ForEachAsync(Enumerable.Range(0, count), new ParallelOptions { MaxDegreeOfParallelism = concurrency, CancellationToken = ct },
            async (_, token) =>
            {
                var scenario = PickBurstScenario(errorRate, slowRate);
                results.Add(await runner.RunAsync(scenario, token, origin: "burst"));
            });
        var elapsed = Stopwatch.GetElapsedTime(started).TotalSeconds;

        var all = results.ToArray();
        var durations = all.Select(r => r.DurationMs).ToArray();
        var summary = new
        {
            count,
            concurrency,
            seconds = Math.Round(elapsed, 2),
            rps = Math.Round(count / Math.Max(elapsed, 0.001), 1),
            p50 = Math.Round(RequestStats.Percentile([.. durations], 0.50), 1),
            p95 = Math.Round(RequestStats.Percentile([.. durations], 0.95), 1),
            p99 = Math.Round(RequestStats.Percentile([.. durations], 0.99), 1),
            byStatus = all.GroupBy(r => r.Status).OrderBy(g => g.Key).ToDictionary(g => g.Key.ToString(System.Globalization.CultureInfo.InvariantCulture), g => g.Count()),
            errorTraces = all.Where(r => r.Status >= 500).Take(5).Select(r => new { r.TraceId, r.Status, r.ErrorCode, r.Scenario }),
            slowTraces = all.OrderByDescending(r => r.DurationMs).Take(3).Select(r => new { r.TraceId, r.DurationMs, r.Scenario }),
        };
        logger.Event(LogLevel.Information, $"load burst finished: {count} orders in {elapsed:0.0}s",
            ("burst.count", count), ("burst.errors", all.Count(r => r.Status >= 500)), ("burst.p95_ms", summary.p95));
        return summary;
    }

    private static Scenario PickBurstScenario(double errorRate, double slowRate)
    {
        var roll = Random.Shared.NextDouble();
        string id;
        if (roll < errorRate)
            id = Random.Shared.Next(3) switch { 0 => "payment-declined", 1 => "unhandled-exception", _ => "out-of-stock" };
        else if (roll < errorRate + slowRate)
            id = Random.Shared.Next(2) == 0 ? "slow-dependency" : "lock-contention";
        else
            id = "checkout-success";
        return ScenarioCatalog.Find(id)!;
    }

    // ── cpu ──────────────────────────────────────────────────────────────────

    public object StartCpu(int seconds, int workers)
    {
        seconds = Math.Clamp(seconds, 5, 300);
        workers = Math.Clamp(workers, 1, Math.Max(1, Environment.ProcessorCount * 2));
        lock (_gate)
        {
            _cpu?.Cancel();
            _cpu = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
            _cpuWorkers = workers;
            _cpuUntil = DateTimeOffset.UtcNow.AddSeconds(seconds);
            var token = _cpu.Token;
            for (var i = 0; i < workers; i++)
            {
                new Thread(() => Burn(token)) { IsBackground = true, Name = $"cpu-burn-{i}" }.Start();
            }
        }
        logger.Event(LogLevel.Warning, $"CPU pressure started: {workers} workers for {seconds}s",
            ("load.kind", "cpu"), ("load.workers", workers), ("load.seconds", seconds), ("error_code", "CPU_PRESSURE"));
        return CpuSnapshot();
    }

    public void StopCpu()
    {
        lock (_gate)
        {
            _cpu?.Cancel();
            _cpu = null;
            _cpuUntil = null;
            _cpuWorkers = 0;
        }
    }

    private static void Burn(CancellationToken token)
    {
        double x = 0.0001;
        while (!token.IsCancellationRequested)
        {
            for (var i = 0; i < 100_000; i++) x = Math.Sqrt(x * x + i) % 1000;
        }
        GC.KeepAlive(x);
    }

    public object CpuSnapshot()
    {
        lock (_gate)
        {
            var running = _cpu is not null && !_cpu.IsCancellationRequested;
            return new { running, workers = running ? _cpuWorkers : 0, until = running ? _cpuUntil : null };
        }
    }

    // ── memory ───────────────────────────────────────────────────────────────

    public static long MemoryLimitBytes()
    {
        foreach (var path in new[] { "/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes" })
        {
            try
            {
                var raw = File.ReadAllText(path).Trim();
                if (long.TryParse(raw, out var bytes) && bytes > 0 && bytes < long.MaxValue / 2) return bytes;
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        return GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;
    }

    public object HoldMemory(int mb, int holdSec)
    {
        var limitMb = MemoryLimitBytes() / (1024 * 1024);
        var capMb = (int)Math.Max(16, limitMb * 0.7 - Environment.WorkingSet / (1024 * 1024));
        var target = Math.Clamp(mb, 16, capMb);
        holdSec = Math.Clamp(holdSec, 10, 600);

        ReleaseMemory(log: false);
        lock (_gate)
        {
            for (var i = 0; i < target; i++)
            {
                var block = new byte[1024 * 1024];
                for (var p = 0; p < block.Length; p += 4096) block[p] = 1; // touch every page so it is resident
                _held.Add(block);
            }
            _memoryUntil = DateTimeOffset.UtcNow.AddSeconds(holdSec);
            _memoryRelease = new CancellationTokenSource();
            var token = _memoryRelease.Token;
            _ = Task.Delay(TimeSpan.FromSeconds(holdSec), token).ContinueWith(t =>
            {
                if (!t.IsCanceled) ReleaseMemory(log: true);
            }, TaskScheduler.Default);
        }
        logger.Event(LogLevel.Warning, $"memory pressure: holding {target} MB for {holdSec}s (limit {limitMb} MB)",
            ("load.kind", "memory"), ("load.mb", target), ("load.limit_mb", limitMb), ("load.seconds", holdSec), ("error_code", "MEMORY_PRESSURE"));
        return MemorySnapshot();
    }

    public void ReleaseMemory(bool log = true)
    {
        int released;
        lock (_gate)
        {
            released = _held.Count;
            _held.Clear();
            _memoryUntil = null;
            _memoryRelease?.Cancel();
            _memoryRelease = null;
        }
        if (released == 0) return;
        GC.Collect(2, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        if (log) logger.Event(LogLevel.Information, $"memory released ({released} MB)", ("load.kind", "memory"), ("load.mb", released));
    }

    public object MemorySnapshot()
    {
        lock (_gate)
        {
            return new
            {
                heldMb = _held.Count,
                until = _memoryUntil,
                limitMb = MemoryLimitBytes() / (1024 * 1024),
                workingSetMb = Environment.WorkingSet / (1024 * 1024),
                gcHeapMb = GC.GetTotalMemory(false) / (1024 * 1024),
            };
        }
    }
}
