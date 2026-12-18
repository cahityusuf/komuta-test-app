using System.Diagnostics;
using KomutaTestApp.Telemetry;

namespace KomutaTestApp.Shop;

public sealed record FaultRule(string Target, double ErrorRate, int LatencyMs, DateTimeOffset ExpiresAt);

/// <summary>
/// Runtime fault injection per shop component: an error rate (503 FAULT_INJECTED),
/// added latency, or both, for a limited time. Every injection shows up as a span
/// event so it is obvious in the trace why a call failed or slowed down.
/// </summary>
public sealed class FaultInjector(ILogger<FaultInjector> logger)
{
    public static readonly string[] Targets = ["orders", "inventory", "payment", "catalog"];

    private readonly Lock _gate = new();
    private readonly Dictionary<string, FaultRule> _rules = new(StringComparer.Ordinal);

    public FaultRule Set(string target, double errorRate, int latencyMs, int durationSec)
    {
        var rule = new FaultRule(target, Math.Clamp(errorRate, 0, 1), Math.Clamp(latencyMs, 0, 10_000),
            DateTimeOffset.UtcNow.AddSeconds(Math.Clamp(durationSec, 10, 3600)));
        lock (_gate) _rules[target] = rule;
        logger.Event(LogLevel.Warning, $"fault injection armed on {target}: {rule.ErrorRate:P0} errors, +{rule.LatencyMs}ms",
            ("error_code", "FAULT_ARMED"), ("chaos.target", target), ("chaos.error_rate", rule.ErrorRate),
            ("chaos.latency_ms", rule.LatencyMs), ("chaos.duration_sec", durationSec));
        return rule;
    }

    public void Clear()
    {
        lock (_gate) _rules.Clear();
        logger.Event(LogLevel.Information, "all fault injections cleared", ("chaos.action", "clear"));
    }

    public IReadOnlyList<FaultRule> Active()
    {
        var now = DateTimeOffset.UtcNow;
        lock (_gate)
        {
            foreach (var expired in _rules.Where(r => r.Value.ExpiresAt <= now).Select(r => r.Key).ToList())
                _rules.Remove(expired);
            return [.. _rules.Values];
        }
    }

    /// <summary>Applies the rule for <paramref name="target"/>; returns true when this call must fail.</summary>
    public async Task<bool> ApplyAsync(string target, CancellationToken ct)
    {
        var rule = Active().FirstOrDefault(r => r.Target == target);
        if (rule is null) return false;

        var activity = Activity.Current;
        if (rule.LatencyMs > 0)
        {
            activity?.AddEvent(new ActivityEvent("chaos.latency_injected", tags: new ActivityTagsCollection
            {
                ["chaos.target"] = target,
                ["chaos.latency_ms"] = rule.LatencyMs,
            }));
            activity?.SetTag("chaos.latency_ms", rule.LatencyMs);
            await Task.Delay(rule.LatencyMs, ct);
        }

        if (rule.ErrorRate > 0 && Random.Shared.NextDouble() < rule.ErrorRate)
        {
            activity?.AddEvent(new ActivityEvent("chaos.error_injected", tags: new ActivityTagsCollection
            {
                ["chaos.target"] = target,
                ["chaos.error_rate"] = rule.ErrorRate,
            }));
            activity?.SetTag("chaos.fault_injected", true);
            return true;
        }
        return false;
    }
}

/// <summary>
/// Background traffic so the dashboards have a baseline: browsing, search and a few
/// orders, each request its own trace rooted at the shop endpoint it hits.
/// </summary>
public sealed class TrafficGenerator(IServiceProvider services, ILogger<TrafficGenerator> logger) : IDisposable
{
    private readonly Lock _gate = new();
    private CancellationTokenSource? _cts;
    private int _rps;
    private long _sent;
    private DateTimeOffset? _startedAt;

    public object Snapshot()
    {
        lock (_gate) return new { running = _cts is not null, rps = _rps, sent = Interlocked.Read(ref _sent), startedAt = _startedAt };
    }

    public void Start(int rps)
    {
        rps = Math.Clamp(rps, 1, 50);
        lock (_gate)
        {
            _cts?.Cancel();
            _cts = new CancellationTokenSource();
            _rps = rps;
            _startedAt = DateTimeOffset.UtcNow;
            var token = _cts.Token;
            _ = Task.Run(() => RunAsync(rps, token), token);
        }
        logger.Event(LogLevel.Information, $"background traffic started at {rps} rps", ("traffic.rps", rps));
    }

    public void Stop()
    {
        lock (_gate)
        {
            if (_cts is null) return;
            _cts.Cancel();
            _cts = null;
            _rps = 0;
            _startedAt = null;
        }
        logger.Event(LogLevel.Information, "background traffic stopped");
    }

    private async Task RunAsync(int rps, CancellationToken token)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1.0 / rps));
        var client = services.GetRequiredService<ShopClient>();
        try
        {
            while (await timer.WaitForNextTickAsync(token))
            {
                Interlocked.Increment(ref _sent);
                _ = FireAsync(client, token);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static readonly Dictionary<string, string> TrafficHeaders = new() { [ShopClient.TriggerHeader] = "traffic" };

    private static async Task FireAsync(ShopClient client, CancellationToken token)
    {
        var roll = Random.Shared.Next(100);
        Func<Task<ShopResponse>> call = roll switch
        {
            < 50 => () => client.CustomerGetAsync("/api/products", TrafficHeaders, token),
            < 70 => () => client.CustomerGetAsync($"/api/products/{Random.Shared.Next(1, 30)}", TrafficHeaders, token),
            < 85 => () => client.CustomerGetAsync($"/api/search?q={SearchTerms[Random.Shared.Next(SearchTerms.Length)]}", TrafficHeaders, token),
            _ => () => client.CustomerPostAsync("/shop/orders", new OrderRequest(), TrafficHeaders, token),
        };

        try
        {
            await call();
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
        }
    }

    private static readonly string[] SearchTerms = ["laptop", "kulaklik", "monitor", "klavye", "kamera", "telefon", "zzz-yok"];

    public void Dispose() => _cts?.Cancel();
}
