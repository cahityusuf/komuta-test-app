using System.Diagnostics;
using KomutaTestApp.Telemetry;

namespace KomutaTestApp.Shop;

/// <summary>
/// The "log story": a nightly ERP stock sync that walks through every log level and
/// fails one batch with a parsing error. It shows level filtering, structured fields,
/// a multi-line stack kept in one record, and jumping from an error log to its trace.
/// </summary>
public static class StockSyncJob
{
    public static async Task<IResult> RunAsync(ILoggerFactory loggers, CancellationToken ct)
    {
        var log = loggers.CreateLogger("KomutaTestApp.StockSync");
        var jobId = $"sync-{Random.Shared.Next(1000, 9999)}";
        var server = Activity.Current;
        server?.SetTag("app.job.id", jobId);

        log.Event(LogLevel.Debug, "loading sync configuration", ("job_id", jobId), ("erp.endpoint", "erp.example/api/v2/stock"));
        log.Event(LogLevel.Information, "nightly stock sync started", ("job_id", jobId), ("batches", 10), ("source", "erp"));

        const int batches = 10;
        const int failingBatch = 7;
        var failed = 0;
        for (var batch = 1; batch <= batches; batch++)
        {
            using var span = AppTelemetry.Source.StartActivity($"stock-sync batch {batch}", ActivityKind.Internal);
            span?.SetTag("app.component", Components.StockSync);
            span?.SetTag("app.job.id", jobId);
            span?.SetTag("app.batch", batch);
            await Backends.QueryAsync("SELECT", "erp_stock_staging", "SELECT sku, qty, unit_price FROM erp_stock_staging WHERE batch = $1", 8, 20, ct);

            if (batch == 4)
            {
                log.Event(LogLevel.Warning, "ERP API answered 429, backing off 250ms", ("job_id", jobId), ("batch", batch),
                    ("error_code", "ERP_RATE_LIMITED"), ("retry.backoff_ms", 250));
                span?.AddEvent(new ActivityEvent("retry", tags: new ActivityTagsCollection { ["retry.backoff_ms"] = 250 }));
                await Task.Delay(250, ct);
            }

            if (batch == failingBatch)
            {
                try
                {
                    ParseUnitPrice("12,50", sku: "SKU-4471");
                }
                catch (FormatException ex)
                {
                    failed++;
                    span?.AddException(ex);
                    span?.SetStatus(ActivityStatusCode.Error, ex.Message);
                    log.Event(LogLevel.Error, ex, $"batch {batch} failed: {ex.Message}", ("job_id", jobId), ("batch", batch),
                        ("error_code", "ERP_SCHEMA_MISMATCH"), ("sku", "SKU-4471"));
                    // A raw multi-line write, the way an unstructured library would print it.
                    await Console.Error.WriteLineAsync(
                        $"ERROR {DateTimeOffset.UtcNow:O} stock sync worker: {ex.GetType().FullName}: {ex.Message}\n{ex.StackTrace}");
                }
                continue;
            }

            await Backends.QueryAsync("UPSERT", "stock", "INSERT INTO stock (sku, available) VALUES ($1, $2) ON CONFLICT (sku) DO UPDATE SET available = EXCLUDED.available", 6, 15, ct);
        }

        if (failed > 0)
        {
            server?.SetStatus(ActivityStatusCode.Error, $"{failed} batch failed");
            log.Event(LogLevel.Error, "nightly stock sync finished with errors", ("job_id", jobId), ("failed_batches", failed),
                ("error_code", "ERP_SCHEMA_MISMATCH"));
        }
        log.Event(LogLevel.Information, "stock sync summary", ("job_id", jobId), ("batches", batches), ("failed_batches", failed),
            ("rows_upserted", (batches - failed) * 250));

        return Results.Ok(new { job_id = jobId, batches, failed_batches = failed, traceId = server?.TraceId.ToHexString() });
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static decimal ParseUnitPrice(string raw, string sku)
    {
        if (!decimal.TryParse(raw, System.Globalization.NumberStyles.Number, System.Globalization.CultureInfo.InvariantCulture, out var price) || raw.Contains(','))
            throw new FormatException($"field 'unit_price' of {sku} expected decimal, got string \"{raw}\"");
        return price;
    }
}
