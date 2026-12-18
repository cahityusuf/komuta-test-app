using KomutaTestApp.Shop;
using KomutaTestApp.Telemetry;

namespace KomutaTestApp.Demo;

public sealed record TrafficRequest(bool? Enabled, int? Rps);

public sealed record FaultRequest(string? Target, double? ErrorRate, int? LatencyMs, int? DurationSec);

public sealed record CpuRequest(int? Seconds, int? Workers);

public sealed record MemoryRequest(int? Mb, int? HoldSec);

public sealed record CrashRequest(string? Confirm);

/// <summary>The demo console's API: scenarios, chaos, load and the live telemetry it draws.</summary>
public static class DemoEndpoints
{
    public static void MapDemo(this IEndpointRouteBuilder app)
    {
        app.MapGet("/healthz", () => Results.Ok(new { status = "ok" }));
        app.MapGet("/readyz", () => Results.Ok(new { status = "ready", version = AppInfo.Version }));

        var demo = app.MapGroup("/demo");

        // ── scenarios ────────────────────────────────────────────────────────
        demo.MapGet("/scenarios", () => Results.Ok(ScenarioCatalog.All));
        demo.MapPost("/scenarios/{id}/run", async (string id, ScenarioRunner runner, CancellationToken ct) =>
        {
            var scenario = ScenarioCatalog.Find(id);
            return scenario is null
                ? Results.NotFound(new { error_code = "UNKNOWN_SCENARIO", message = $"no scenario '{id}'" })
                : Results.Ok(await runner.RunAsync(scenario, ct));
        });

        // ── chaos ────────────────────────────────────────────────────────────
        demo.MapPost("/chaos/traffic", (TrafficRequest body, TrafficGenerator traffic) =>
        {
            if (body.Enabled == false) traffic.Stop();
            else traffic.Start(body.Rps ?? 5);
            return Results.Ok(traffic.Snapshot());
        });
        demo.MapPost("/chaos/faults", (FaultRequest body, FaultInjector faults) =>
        {
            var target = (body.Target ?? "payment").Trim().ToLowerInvariant();
            if (!FaultInjector.Targets.Contains(target))
                return Results.BadRequest(new { error_code = "UNKNOWN_TARGET", message = $"target must be one of {string.Join(", ", FaultInjector.Targets)}" });
            return Results.Ok(faults.Set(target, body.ErrorRate ?? 0.5, body.LatencyMs ?? 0, body.DurationSec ?? 120));
        });
        demo.MapDelete("/chaos/faults", (FaultInjector faults) =>
        {
            faults.Clear();
            return Results.Ok(faults.Active());
        });

        // ── load ─────────────────────────────────────────────────────────────
        demo.MapPost("/load/burst", async (BurstRequest? body, LoadLab load, CancellationToken ct) =>
            Results.Ok(await load.BurstAsync(body ?? new BurstRequest(null, null, null, null), ct)));
        demo.MapPost("/load/cpu", (CpuRequest? body, LoadLab load) =>
            Results.Ok(load.StartCpu(body?.Seconds ?? 30, body?.Workers ?? Environment.ProcessorCount)));
        demo.MapDelete("/load/cpu", (LoadLab load) =>
        {
            load.StopCpu();
            return Results.Ok(load.CpuSnapshot());
        });
        demo.MapPost("/load/memory", (MemoryRequest? body, LoadLab load) =>
            Results.Ok(load.HoldMemory(body?.Mb ?? 128, body?.HoldSec ?? 60)));
        demo.MapDelete("/load/memory", (LoadLab load) =>
        {
            load.ReleaseMemory();
            return Results.Ok(load.MemorySnapshot());
        });

        demo.MapPost("/crash", (CrashRequest? body, ILogger<CrashRequest> logger, IHostApplicationLifetime lifetime) =>
        {
            if (body?.Confirm != "CRASH")
                return Results.BadRequest(new { error_code = "CONFIRMATION_REQUIRED", message = "send {\"confirm\":\"CRASH\"} to really exit the process" });

            logger.Event(LogLevel.Critical, "fatal: demo crash requested, exiting with code 2",
                ("error_code", "PROCESS_CRASH"), ("exit_code", 2), ("instance", AppInfo.Instance));
            _ = Task.Run(async () =>
            {
                await Task.Delay(500);
                Environment.Exit(2);
            });
            return Results.Accepted(value: new { exiting = true, exitCode = 2, instance = AppInfo.Instance });
        });

        // ── telemetry (read by the console; kept out of the trace store) ─────
        var telemetry = demo.MapGroup("/telemetry");
        telemetry.MapGet("/state", (RequestStats stats, TrafficGenerator traffic, FaultInjector faults, LoadLab load, LiveFeed feed) =>
            Results.Ok(new
            {
                app = new
                {
                    name = AppInfo.ServiceName,
                    version = AppInfo.Version,
                    instance = AppInfo.Instance,
                    runtime = AppInfo.Runtime,
                    startedAt = AppInfo.StartedAt,
                    uptimeSec = (long)(DateTimeOffset.UtcNow - AppInfo.StartedAt).TotalSeconds,
                    serviceId = AppInfo.ServiceId,
                },
                instrumentation = InstrumentationStatus.Snapshot(),
                links = KomutaLinks.For(null),
                stats = stats.Snapshot(),
                traffic = traffic.Snapshot(),
                faults = faults.Active(),
                load = new { cpu = load.CpuSnapshot(), memory = load.MemorySnapshot() },
                liveSubscribers = feed.SubscriberCount,
            }));
        telemetry.MapGet("/traces", (TraceStore store, int? limit, bool? scenarioOnly) =>
            Results.Ok(store.Recent(Math.Clamp(limit ?? 30, 1, 200), scenarioOnly ?? false)));
        telemetry.MapGet("/traces/{traceId}", (string traceId, TraceStore store) =>
            store.Get(traceId) is { } detail
                ? Results.Ok(new { detail.Summary, detail.Spans, links = KomutaLinks.For(traceId) })
                : Results.NotFound(new { error_code = "TRACE_NOT_FOUND", message = "trace is not in the in-app buffer (it keeps the last 200)" }));
        telemetry.MapGet("/logs", (LogStore logs, long? since, int? limit, string? traceId) =>
        {
            var (last, entries) = logs.Since(since ?? 0, Math.Clamp(limit ?? 200, 1, 500), string.IsNullOrWhiteSpace(traceId) ? null : traceId);
            return Results.Ok(new { last, entries });
        });
        telemetry.MapGet("/stream", (HttpContext context, LiveFeed feed, CancellationToken ct) => feed.StreamAsync(context, ct));
    }
}

/// <summary>Pushes the KPI snapshot to live consoles once a second.</summary>
public sealed class StatsPublisher(RequestStats stats, LiveFeed feed) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                if (feed.SubscriberCount > 0) feed.Publish("stats", stats.Snapshot());
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
