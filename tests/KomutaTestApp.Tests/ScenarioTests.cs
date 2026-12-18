using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using KomutaTestApp.Telemetry;

namespace KomutaTestApp.Tests;

[Collection(AppCollection.Name)]
public sealed class ScenarioTests(AppFixture app)
{
    private async Task<TraceDetail> WaitForTraceAsync(string traceId, Func<TraceDetail, bool>? until = null)
    {
        var store = app.Service<TraceStore>();
        var deadline = Stopwatch.StartNew();
        TraceDetail? detail = null;
        while (deadline.Elapsed < TimeSpan.FromSeconds(5))
        {
            detail = store.Get(traceId);
            if (detail is not null && (until is null || until(detail))) return detail;
            await Task.Delay(50);
        }
        Assert.NotNull(detail);
        return detail!;
    }

    [Fact]
    public async Task Checkout_is_one_trace_across_every_component()
    {
        var result = await app.RunScenarioAsync("checkout-success");
        Assert.Equal(201, result.GetProperty("status").GetInt32());
        var traceId = result.GetProperty("traceId").GetString()!;

        var trace = await WaitForTraceAsync(traceId, d => d.Spans.Any(s => s.Name == "orders.created process"));

        Assert.All(trace.Spans, s => Assert.Equal(traceId, s.TraceId));
        var components = trace.Spans.Select(s => s.Component).ToHashSet();
        foreach (var expected in new[] { Components.OrderApi, Components.Inventory, Components.Payment,
                     Components.PaymentProvider, Components.Postgres, Components.Redis, Components.Queue, Components.Notification })
            Assert.Contains(expected, components);

        // The customer's request starts the trace: POST /shop/orders is the root, so the
        // trace is listed under that endpoint in Komuta.
        var root = Assert.Single(trace.Spans, s => s.ParentSpanId is null);
        Assert.Equal("server", root.Kind);
        Assert.Equal("POST /shop/orders", root.Name);
        Assert.Equal("checkout-success", root.Attributes.GetValueOrDefault("app.scenario")?.ToString());

        // Every further hop is a real server span whose parent is the caller's client span.
        var servers = trace.Spans.Where(s => s.Kind == "server" && s != root).ToList();
        Assert.True(servers.Count >= 3);
        var ids = trace.Spans.Select(s => s.SpanId).ToHashSet();
        Assert.All(servers, s => Assert.Contains(s.ParentSpanId!, ids));

        Assert.Equal("ok", trace.Summary.Status);
        Assert.Equal("checkout-success", trace.Summary.Scenario);
        Assert.Equal(0, trace.Summary.ErrorCount);
    }

    [Fact]
    public async Task Payment_declined_fails_in_the_provider_call_and_logs_carry_the_trace_id()
    {
        var result = await app.RunScenarioAsync("payment-declined");
        Assert.Equal(502, result.GetProperty("status").GetInt32());
        Assert.Equal("PAYMENT_DECLINED", result.GetProperty("errorCode").GetString());
        var traceId = result.GetProperty("traceId").GetString()!;

        var trace = await WaitForTraceAsync(traceId);
        Assert.Equal("error", trace.Summary.Status);
        var provider = Assert.Single(trace.Spans, s => s.Component == Components.PaymentProvider);
        Assert.Equal("error", provider.Status);
        Assert.Equal("402", provider.Attributes["http.response.status_code"]);

        var (_, logs) = app.Service<LogStore>().Since(0, 500, traceId);
        var declined = logs.Where(l => l.Fields.GetValueOrDefault("error_code") == "PAYMENT_DECLINED").ToList();
        Assert.NotEmpty(declined);
        Assert.All(declined, l => Assert.Equal("error", l.Level));
        Assert.All(logs, l => Assert.Equal(traceId, l.TraceId));
    }

    [Fact]
    public async Task Unhandled_exception_becomes_an_exception_event_with_a_stack()
    {
        var result = await app.RunScenarioAsync("unhandled-exception");
        Assert.Equal(500, result.GetProperty("status").GetInt32());
        var traceId = result.GetProperty("traceId").GetString()!;

        var trace = await WaitForTraceAsync(traceId);
        var payment = Assert.Single(trace.Spans, s => s.Component == Components.Payment && s.Kind == "server");
        Assert.Equal("error", payment.Status);
        var exception = Assert.Single(payment.Events, e => e.Name == "exception");
        Assert.Equal(typeof(NullReferenceException).FullName, exception.Attributes["exception.type"]);
        Assert.Contains(nameof(Shop.ShopEndpoints.ConvertToSettlementCurrency), exception.Attributes["exception.stacktrace"]);

        var (_, logs) = app.Service<LogStore>().Since(0, 500, traceId);
        var unhandled = Assert.Single(logs, l => l.Fields.GetValueOrDefault("error_code") == "UNHANDLED_EXCEPTION");
        Assert.Contains("NullReferenceException", unhandled.Exception);
    }

    [Fact]
    public async Task Out_of_stock_is_a_4xx_warning_not_a_failed_trace()
    {
        var result = await app.RunScenarioAsync("out-of-stock");
        Assert.Equal(409, result.GetProperty("status").GetInt32());
        Assert.Equal("OUT_OF_STOCK", result.GetProperty("errorCode").GetString());

        var trace = await WaitForTraceAsync(result.GetProperty("traceId").GetString()!);
        Assert.Equal("warn", trace.Summary.Status);
        Assert.Equal(409, trace.Summary.HttpStatus);
    }

    [Fact]
    public async Task Retry_recovers_after_two_failed_provider_calls()
    {
        var result = await app.RunScenarioAsync("retry-recovered");
        Assert.Equal(201, result.GetProperty("status").GetInt32());

        var trace = await WaitForTraceAsync(result.GetProperty("traceId").GetString()!);
        var calls = trace.Spans.Where(s => s.Component == Components.PaymentProvider).ToList();
        Assert.Equal(3, calls.Count);
        Assert.Equal(2, calls.Count(c => c.Status == "error"));
        Assert.Equal("warn", trace.Summary.Status);
    }

    [Fact]
    public async Task Injected_fault_fails_the_target_and_clears()
    {
        using (var arm = await app.Http.PostAsJsonAsync("/demo/chaos/faults", new { target = "inventory", errorRate = 1.0, durationSec = 30 }))
            arm.EnsureSuccessStatusCode();
        try
        {
            var result = await app.RunScenarioAsync("checkout-success");
            Assert.Equal(502, result.GetProperty("status").GetInt32());
            Assert.Equal("FAULT_INJECTED", result.GetProperty("errorCode").GetString());
        }
        finally
        {
            (await app.Http.DeleteAsync("/demo/chaos/faults")).EnsureSuccessStatusCode();
        }

        var after = await app.RunScenarioAsync("checkout-success");
        Assert.Equal(201, after.GetProperty("status").GetInt32());
    }

    [Fact]
    public async Task Crash_needs_explicit_confirmation()
    {
        using var response = await app.Http.PostAsJsonAsync("/demo/crash", new { confirm = "yes" });
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Responses_carry_request_and_trace_ids_and_health_stays_out_of_the_buffer()
    {
        using var response = await app.Http.GetAsync("/api/products/3");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.Contains("X-Request-Id"));
        var traceId = Assert.Single(response.Headers.GetValues("X-Trace-Id"));
        Assert.Equal(32, traceId.Length);

        (await app.Http.GetAsync("/healthz")).EnsureSuccessStatusCode();
        (await app.Http.GetAsync("/demo/telemetry/state")).EnsureSuccessStatusCode();
        await Task.Delay(100);

        // The test's own HttpClient span is recorded (it is a root here); the server
        // side of quiet endpoints must not be.
        var store = app.Service<TraceStore>();
        var serverPaths = store.Recent(200, false)
            .SelectMany(t => store.Get(t.TraceId)?.Spans ?? [])
            .Where(s => s.Kind == "server")
            .Select(s => s.Attributes.GetValueOrDefault("url.path") ?? s.Name)
            .ToList();
        Assert.Contains("/api/products/3", serverPaths);
        Assert.DoesNotContain(serverPaths, p => p.Contains("healthz") || p.Contains("/demo/"));
    }

    [Fact]
    public async Task Scenario_catalog_is_complete_and_bilingual()
    {
        var scenarios = await app.Http.GetFromJsonAsync<JsonElement>("/demo/scenarios", AppFixture.Json);
        Assert.True(scenarios.GetArrayLength() >= 10);
        foreach (var s in scenarios.EnumerateArray())
        {
            Assert.False(string.IsNullOrWhiteSpace(s.GetProperty("title").GetProperty("tr").GetString()));
            Assert.False(string.IsNullOrWhiteSpace(s.GetProperty("title").GetProperty("en").GetString()));
            Assert.False(string.IsNullOrWhiteSpace(s.GetProperty("komuta").GetProperty("en").GetString()));
        }
    }
}
