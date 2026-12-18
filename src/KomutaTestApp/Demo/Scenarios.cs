using System.Diagnostics;
using KomutaTestApp.Shop;
using KomutaTestApp.Telemetry;

namespace KomutaTestApp.Demo;

public sealed record Text(string Tr, string En);

/// <summary>One presentable incident: what it does, what to expect, where to look in Komuta.</summary>
public sealed record Scenario(
    string Id,
    string Group,
    string Tone,
    string Expect,
    Text Title,
    Text Summary,
    Text Komuta,
    string KomutaView,
    OrderRequest? Order = null,
    string? Path = null);

public static class ScenarioCatalog
{
    public static readonly IReadOnlyList<Scenario> All =
    [
        new("checkout-success", "journey", "ok", "201",
            new("Başarılı sipariş", "Successful checkout"),
            new("Sipariş → stok → ödeme → veritabanı → kuyruk → e-posta. Tek istek, 6 bileşen, tek dağıtık iz.",
                "Order → inventory → payment → database → queue → e-mail. One request, 6 components, one distributed trace."),
            new("İzler'de tek izi aç: her bileşenin süresi şelalede. Loglar aynı trace_id ile bağlı.",
                "Open the trace: every component's time in the waterfall. Logs share its trace_id."),
            "traces", new OrderRequest()),

        new("payment-declined", "failure", "error", "502",
            new("Ödeme reddedildi", "Payment declined"),
            new("Dış ödeme sağlayıcısı kartı 402 ile reddeder; ödeme servisi 502, sipariş başarısız.",
                "The external card processor answers 402; the payment service returns 502 and the order fails."),
            new("Hatalı izde kırmızı span'i göster: hata sağlayıcı çağrısında. Loglarda error_code=PAYMENT_DECLINED.",
                "Show the red span: the failure is in the provider call. Logs carry error_code=PAYMENT_DECLINED."),
            "traces", new OrderRequest(Fail: FailModes.Payment)),

        new("out-of-stock", "failure", "warn", "409",
            new("Stok yetersiz", "Out of stock"),
            new("Stok servisi iş kuralı hatası döner (409). Sistem hatası değil, uyarı seviyesinde log.",
                "Inventory returns a business-rule error (409). Not a system fault: a warning-level log."),
            new("4xx ile 5xx'i ayır: iz kaydedilir ama servis sağlığını bozmaz. Loglarda seviye: warn.",
                "Tell 4xx from 5xx: the trace is kept but service health stays green. Log level: warn."),
            "logs", new OrderRequest(Fail: FailModes.Inventory)),

        new("unhandled-exception", "failure", "error", "500",
            new("Yakalanmamış istisna", "Unhandled exception"),
            new("Ödeme kodunda gerçek bir hata: NullReferenceException. İstek 500 ile düşer.",
                "A real bug in the payment code: NullReferenceException. The request fails with 500."),
            new("İzde exception olayını ve tam stack trace'i göster; aynı hata loglarda tek kayıt olarak durur.",
                "Show the exception event with its full stack in the trace; the same error is one log record."),
            "traces", new OrderRequest(Fail: FailModes.Exception)),

        new("db-timeout", "failure", "error", "504 · 3s",
            new("Veritabanı zaman aşımı", "Database timeout"),
            new("Ödeme alındıktan sonra sipariş kaydı 3 sn'de zaman aşımına uğrar (SQLSTATE 57014).",
                "After the card is charged, saving the order times out at 3 s (SQLSTATE 57014)."),
            new("Yavaş ve hatalı iz: 3 sn'lik INSERT span'i, db.query.text ve hata kodu.",
                "Slow and failed trace: the 3 s INSERT span with db.query.text and the error code."),
            "traces", new OrderRequest(Fail: FailModes.DbTimeout)),

        new("n-plus-one", "latency", "slow", "~1.5s",
            new("N+1 sorgu", "N+1 queries"),
            new("Sepet fiyatları tek tek yüklenir: tek siparişte 80-100 sorgu, ~1,5 sn.",
                "Cart prices are loaded one by one: 80-100 queries for one order, ~1.5 s."),
            new("Şelalede yüzlerce kısa SELECT: yavaşlığın kaynağı tek bakışta görünür.",
                "Hundreds of short SELECTs in the waterfall: the cause of the slowness is obvious at a glance."),
            "traces", new OrderRequest(Slow: SlowModes.NPlusOne)),

        new("slow-dependency", "latency", "slow", "~1.3s",
            new("Yavaş dış servis", "Slow dependency"),
            new("Ödeme sağlayıcısı 1,2-1,5 sn'de cevap verir; kendi kodumuz hızlı.",
                "The card processor takes 1.2-1.5 s to answer; our own code is fast."),
            new("Gecikme bizim kodumuzda değil: span'in peer.service'i payment-provider.",
                "The latency is not in our code: the span's peer.service is payment-provider."),
            "traces", new OrderRequest(Slow: SlowModes.External)),

        new("lock-contention", "latency", "slow", "~1.2s",
            new("Satır kilidi beklemesi", "Lock contention"),
            new("Stok güncellemesi, stok senkronizasyon işinin tuttuğu satır kilidini bekler.",
                "The stock update waits for a row lock held by the stock-sync job."),
            new("UPDATE span'inde lock.wait ve lock.acquired olayları arasındaki süre.",
                "The time between the lock.wait and lock.acquired events on the UPDATE span."),
            "traces", new OrderRequest(Slow: SlowModes.Lock)),

        new("retry-recovered", "resilience", "warn", "201 · 3×",
            new("Yeniden deneme ile kurtarma", "Recovered by retry"),
            new("Sağlayıcı iki kez 503 döner, üçüncü denemede başarılı. Kullanıcı hatayı görmez.",
                "The provider fails twice with 503 and succeeds on the third try. The user never sees an error."),
            new("Başarılı ama içinde hata olan iz: üç sağlayıcı çağrısı, retry olayları ve uyarı logları.",
                "A successful trace that hides failures: three provider calls, retry events and warning logs."),
            "traces", new OrderRequest(Fail: FailModes.Retry)),

        new("log-story", "logs", "logs", "200 · 1 err",
            new("Gece senkronizasyon logları", "Nightly sync logs"),
            new("ERP stok senkronizasyonu: debug'dan error'a tüm seviyeler, bir partide ayrıştırma hatası.",
                "ERP stock sync: every level from debug to error, one batch fails to parse."),
            new("Loglar'da seviye filtresi, error_code alanı ve stack trace; trace_id ile ize geç.",
                "In Logs: level filter, the error_code field and the stack trace; jump to the trace by trace_id."),
            "logs", Path: "/jobs/stock-sync"),
    ];

    public static Scenario? Find(string id) => All.FirstOrDefault(s => s.Id == id);
}

public sealed record ScenarioResult(
    string Scenario,
    string TraceId,
    int Status,
    double DurationMs,
    bool Ok,
    string? ErrorCode,
    Dictionary<string, object?>? Body,
    object Links);

public sealed class ScenarioRunner(ShopClient shop)
{
    /// <summary>
    /// Sends the scenario's request the way a customer's browser would: without trace
    /// context, so the shop endpoint (e.g. POST /shop/orders) is the root of a fresh
    /// trace. Komuta lists a trace under an endpoint only when that endpoint is its
    /// root, and the trace starts with the business request, not with this console's
    /// own control call. The scenario id travels in a header and tags the root span.
    /// </summary>
    public async Task<ScenarioResult> RunAsync(Scenario scenario, CancellationToken ct, string? origin = "console")
    {
        RequestContext.RequestId = Guid.NewGuid().ToString();
        var headers = new Dictionary<string, string>
        {
            [ShopClient.ScenarioHeader] = scenario.Id,
            [ShopClient.TriggerHeader] = origin ?? "console",
        };

        var started = Stopwatch.GetTimestamp();
        ShopResponse response;
        try
        {
            response = await shop.CustomerPostAsync(scenario.Path ?? "/shop/orders", scenario.Path is null ? scenario.Order ?? new OrderRequest() : new { }, headers, ct);
        }
        catch (HttpRequestException ex)
        {
            response = new ShopResponse(503, new Dictionary<string, object?> { ["error_code"] = "UPSTREAM_UNREACHABLE", ["message"] = ex.Message });
        }

        var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
        var traceId = response.TraceId ?? "";
        return new ScenarioResult(scenario.Id, traceId, response.Status, Math.Round(elapsed, 1), response.IsSuccess,
            response.ErrorCode, response.Body, KomutaLinks.For(traceId));
    }
}

public static class KomutaLinks
{
    public static object For(string? traceId)
    {
        var console = AppInfo.ConsoleUrl;
        var serviceId = AppInfo.ServiceId;
        if (serviceId is null)
            return new { service = (string?)null, trace = (string?)null, logs = (string?)null, metrics = (string?)null, console };

        var service = $"{console}/services/{serviceId}";
        return new
        {
            service = $"{service}/dashboard",
            trace = traceId is null ? $"{service}/observability/telemetry/traces" : $"{service}/observability/telemetry/traces?traceId={traceId}",
            traces = $"{service}/observability/telemetry/traces",
            logs = $"{service}/logs",
            metrics = $"{service}/observability/telemetry/metrics",
            console,
        };
    }
}
