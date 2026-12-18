using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Threading.Channels;
using KomutaTestApp.Telemetry;

namespace KomutaTestApp.Shop;

/// <summary>What a demo order should run into. Both default to "none" (a healthy order).</summary>
public sealed record OrderRequest(string? Fail = null, string? Slow = null, int? Items = null, string? Tier = null);

internal sealed record ReserveRequest(string OrderId, int Items, string? Fail, string? Slow);

internal sealed record ChargeRequest(string OrderId, decimal Amount, string Currency, string? Fail, string? Slow);

internal sealed record NotifyRequest(string OrderId, string Template);

/// <summary>An order-created message on the in-process queue, carrying its producer's trace context.</summary>
internal sealed record OrderCreatedMessage(string OrderId, ActivityContext Producer, string? RequestId);

public static class FailModes
{
    public const string None = "none";
    public const string Inventory = "inventory";
    public const string Payment = "payment";
    public const string DbTimeout = "db-timeout";
    public const string Exception = "exception";
    public const string Retry = "retry";

    public static readonly string[] All = [None, Inventory, Payment, DbTimeout, Exception, Retry];
}

public static class SlowModes
{
    public const string None = "none";
    public const string NPlusOne = "n-plus-one";
    public const string External = "external";
    public const string Lock = "lock";

    public static readonly string[] All = [None, NPlusOne, External, Lock];
}

/// <summary>
/// A small e-commerce backend: order API → inventory + payment (+ an external card
/// processor) → PostgreSQL / Redis → order-created queue → notification. Every hop
/// is a real HTTP call over loopback, so one order is one distributed trace.
/// </summary>
public static class ShopEndpoints
{
    private static readonly string[] Tiers = ["standard", "gold", "platinum"];

    public static void MapShop(this IEndpointRouteBuilder app)
    {
        app.MapPost("/shop/orders", PlaceOrderAsync);
        app.MapPost("/svc/inventory/reserve", ReserveAsync);
        app.MapPost("/svc/payment/charge", ChargeAsync);
        app.MapPost("/svc/notify", NotifyAsync);
        app.MapGet("/api/products", ListProductsAsync);
        app.MapGet("/api/products/{id:int}", GetProductAsync);
        app.MapGet("/api/search", SearchAsync);
        app.MapPost("/jobs/stock-sync", StockSyncJob.RunAsync);
    }

    // ── order-api ────────────────────────────────────────────────────────────

    private static async Task<IResult> PlaceOrderAsync(OrderRequest? body, ShopClient shop, FaultInjector faults,
        OrderQueue queue, ILoggerFactory loggers, CancellationToken ct)
    {
        var log = loggers.CreateLogger("KomutaTestApp.OrderApi");
        body ??= new OrderRequest();
        var fail = Normalize(body.Fail, FailModes.All);
        var slow = Normalize(body.Slow, SlowModes.All);
        var orderId = $"ord-{Random.Shared.Next(100000, 999999)}";
        var items = Math.Clamp(body.Items ?? Random.Shared.Next(1, 6), 1, 50);
        var tier = body.Tier ?? Tiers[Random.Shared.Next(Tiers.Length)];
        var amount = Math.Round(items * (decimal)(Random.Shared.NextDouble() * 900 + 100), 2);

        var server = Activity.Current;
        server?.SetTag("app.order.id", orderId);
        server?.SetTag("app.order.items", items);
        server?.SetTag("app.customer.tier", tier);
        server?.SetTag("app.demo.fail", fail);
        server?.SetTag("app.demo.slow", slow);

        log.Event(LogLevel.Information, "order received",
            ("order_id", orderId), ("items", items), ("customer_tier", tier), ("amount", amount));

        if (await faults.ApplyAsync("orders", ct))
            return Fail(log, server, 503, "FAULT_INJECTED", "order-api is failing (injected fault)", orderId);

        await Backends.CacheAsync("GET", $"cart:{orderId}", hit: Random.Shared.Next(4) > 0, ct);
        await Backends.QueryAsync("SELECT", "customers", "SELECT id, tier, credit_limit FROM customers WHERE id = $1", 3, 9, ct);

        if (slow == SlowModes.NPlusOne)
        {
            var queries = Random.Shared.Next(80, 100);
            log.Event(LogLevel.Warning, $"loading prices one by one: {queries} queries for one cart",
                ("order_id", orderId), ("db.query_count", queries), ("error_code", "N_PLUS_ONE_QUERY"));
            server?.SetTag("app.db.query_count", queries);
            for (var i = 0; i < queries; i++)
                await Backends.QueryAsync("SELECT", "product_prices", "SELECT price FROM product_prices WHERE product_id = $1", 8, 13, ct);
        }
        else
        {
            await Backends.QueryAsync("SELECT", "product_prices", "SELECT product_id, price FROM product_prices WHERE product_id = ANY($1)", 4, 12, ct);
        }

        var reserve = await shop.PostAsync("/svc/inventory/reserve", new ReserveRequest(orderId, items, fail, slow), ct);
        if (!reserve.IsSuccess)
        {
            var status = reserve.Status == 409 ? 409 : 502;
            return Fail(log, server, status, reserve.ErrorCode ?? "INVENTORY_UNAVAILABLE",
                reserve.Message ?? "inventory reservation failed", orderId);
        }

        var charge = await shop.PostAsync("/svc/payment/charge", new ChargeRequest(orderId, amount, "TRY", fail, slow), ct);
        if (!charge.IsSuccess)
        {
            var code = charge.Status == 500 ? "PAYMENT_SERVICE_ERROR" : charge.ErrorCode ?? "PAYMENT_FAILED";
            var message = charge.Status == 500 ? "payment service crashed while charging the card" : charge.Message ?? "payment failed";
            return Fail(log, server, charge.Status == 500 ? 500 : 502, code, message, orderId);
        }

        if (fail == FailModes.DbTimeout)
        {
            var ex = await Backends.TimeoutQueryAsync("orders",
                "INSERT INTO orders (id, customer_id, total, status) VALUES ($1, $2, $3, 'paid')", ct);
            server?.AddException(ex);
            return Fail(log, server, 504, "DB_TIMEOUT", "orders table did not answer within 3s (SQLSTATE 57014)", orderId, ex);
        }

        await Backends.QueryAsync("INSERT", "orders", "INSERT INTO orders (id, customer_id, total, status) VALUES ($1, $2, $3, 'paid')", 6, 14, ct);
        queue.Publish(orderId);

        log.Event(LogLevel.Information, "order placed",
            ("order_id", orderId), ("amount", amount), ("currency", "TRY"), ("payment_attempts", charge.Body?.GetValueOrDefault("attempts")?.ToString()));
        return Results.Json(new { order_id = orderId, status = "paid", amount, currency = "TRY", traceId = server?.TraceId.ToHexString() },
            statusCode: StatusCodes.Status201Created);
    }

    // ── inventory ────────────────────────────────────────────────────────────

    private static async Task<IResult> ReserveAsync(ReserveRequest body, FaultInjector faults, ILoggerFactory loggers, CancellationToken ct)
    {
        var log = loggers.CreateLogger("KomutaTestApp.Inventory");
        var server = Activity.Current;
        server?.SetTag("app.order.id", body.OrderId);

        if (await faults.ApplyAsync("inventory", ct))
            return Fail(log, server, 503, "FAULT_INJECTED", "inventory is failing (injected fault)", body.OrderId);

        await Backends.CacheAsync("GET", $"stock:{body.OrderId}", hit: false, ct);

        if (body.Slow == SlowModes.Lock)
        {
            using var span = Backends.StartDb("UPDATE", "stock", "UPDATE stock SET reserved = reserved + $1 WHERE sku = ANY($2) -- FOR UPDATE");
            span?.AddEvent(new ActivityEvent("lock.wait", tags: new ActivityTagsCollection
            {
                ["db.lock.mode"] = "RowExclusiveLock",
                ["db.lock.blocked_by"] = "stock-sync batch (pid 4127)",
            }));
            log.Event(LogLevel.Warning, "waiting for a row lock on stock held by the stock-sync job",
                ("order_id", body.OrderId), ("error_code", "LOCK_WAIT"), ("db.lock.wait_ms", 1100));
            await Task.Delay(Random.Shared.Next(1100, 1300), ct);
            span?.AddEvent(new ActivityEvent("lock.acquired"));
        }
        else
        {
            await Backends.QueryAsync("UPDATE", "stock", "UPDATE stock SET reserved = reserved + $1 WHERE sku = ANY($2)", 4, 10, ct);
        }

        if (body.Fail == FailModes.Inventory)
        {
            await Backends.QueryAsync("SELECT", "stock", "SELECT sku, available FROM stock WHERE sku = ANY($1)", 3, 6, ct);
            return Fail(log, server, 409, "OUT_OF_STOCK", "SKU-4471 has 0 units left, 2 requested", body.OrderId, level: LogLevel.Warning);
        }

        return Results.Ok(new { reserved = body.Items, order_id = body.OrderId });
    }

    // ── payment ──────────────────────────────────────────────────────────────

    private static async Task<IResult> ChargeAsync(ChargeRequest body, FaultInjector faults, ILoggerFactory loggers, CancellationToken ct)
    {
        var log = loggers.CreateLogger("KomutaTestApp.Payment");
        var server = Activity.Current;
        server?.SetTag("app.order.id", body.OrderId);
        server?.SetTag("app.payment.amount", body.Amount.ToString(CultureInfo.InvariantCulture));
        server?.SetTag("app.payment.currency", body.Currency);

        if (await faults.ApplyAsync("payment", ct))
            return Fail(log, server, 503, "FAULT_INJECTED", "payment is failing (injected fault)", body.OrderId);

        if (body.Fail == FailModes.Exception)
        {
            // A real bug: the FX rate cache has no entry for the currency and the code
            // dereferences it anyway. The middleware turns it into a 500 + exception event.
            _ = ConvertToSettlementCurrency(body.Amount, body.Currency);
        }

        await Backends.QueryAsync("SELECT", "payment_methods", "SELECT token, brand FROM payment_methods WHERE customer_id = $1", 3, 8, ct);

        if (body.Fail == FailModes.Payment)
        {
            await Backends.PaymentProviderAsync(402, Random.Shared.Next(90, 160), "card_declined", ct);
            return Fail(log, server, 502, "PAYMENT_DECLINED", "payment provider declined the card (issuer code 05: do not honor)", body.OrderId);
        }

        var attempts = 1;
        if (body.Fail == FailModes.Retry)
        {
            for (; attempts <= 2; attempts++)
            {
                await Backends.PaymentProviderAsync(503, Random.Shared.Next(60, 110), "service_unavailable", ct, attempts);
                var backoff = 150 * attempts;
                log.Event(LogLevel.Warning, $"payment provider unavailable, retrying in {backoff}ms (attempt {attempts}/3)",
                    ("order_id", body.OrderId), ("error_code", "PROVIDER_UNAVAILABLE"), ("retry.attempt", attempts), ("retry.backoff_ms", backoff));
                server?.AddEvent(new ActivityEvent("retry", tags: new ActivityTagsCollection
                {
                    ["retry.attempt"] = attempts,
                    ["retry.backoff_ms"] = backoff,
                }));
                await Task.Delay(backoff, ct);
            }
        }

        var latency = body.Slow == SlowModes.External ? Random.Shared.Next(1200, 1500) : Random.Shared.Next(60, 140);
        if (body.Slow == SlowModes.External)
        {
            log.Event(LogLevel.Warning, $"payment provider answered slowly ({latency}ms, SLO 300ms)",
                ("order_id", body.OrderId), ("error_code", "SLOW_DEPENDENCY"), ("peer.service", "payment-provider"), ("duration_ms", latency));
        }
        await Backends.PaymentProviderAsync(200, latency, null, ct, attempts);
        await Backends.QueryAsync("INSERT", "payments", "INSERT INTO payments (order_id, amount, provider_ref) VALUES ($1, $2, $3)", 4, 9, ct);
        server?.SetTag("app.payment.attempts", attempts);
        return Results.Ok(new { charged = body.Amount, order_id = body.OrderId, attempts });
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static decimal ConvertToSettlementCurrency(decimal amount, string currency)
    {
        FxRate? rate = FxRates.GetValueOrDefault(currency);
        return amount * rate!.Rate;
    }

    internal sealed record FxRate(decimal Rate);

    private static readonly Dictionary<string, FxRate> FxRates = new() { ["EUR"] = new(1m), ["USD"] = new(0.92m) };

    // ── notification ─────────────────────────────────────────────────────────

    private static async Task<IResult> NotifyAsync(NotifyRequest body, ILoggerFactory loggers, CancellationToken ct)
    {
        var log = loggers.CreateLogger("KomutaTestApp.Notification");
        await Backends.SmtpAsync(body.Template, ct);
        log.Event(LogLevel.Information, "order confirmation e-mail sent", ("order_id", body.OrderId), ("template", body.Template));
        return Results.Ok(new { sent = true });
    }

    // ── catalog-api (background traffic) ─────────────────────────────────────

    private static async Task<IResult> ListProductsAsync(FaultInjector faults, ILoggerFactory loggers, CancellationToken ct)
    {
        if (await faults.ApplyAsync("catalog", ct))
            return Fail(loggers.CreateLogger("KomutaTestApp.Catalog"), Activity.Current, 503, "FAULT_INJECTED", "catalog is failing (injected fault)", null);
        await Backends.CacheAsync("GET", "catalog:home", hit: true, ct);
        return Results.Ok(new { items = Enumerable.Range(1, 12).Select(i => new { id = i, name = $"Product {i}" }) });
    }

    private static async Task<IResult> GetProductAsync(int id, FaultInjector faults, ILoggerFactory loggers, CancellationToken ct)
    {
        var log = loggers.CreateLogger("KomutaTestApp.Catalog");
        if (await faults.ApplyAsync("catalog", ct))
            return Fail(log, Activity.Current, 503, "FAULT_INJECTED", "catalog is failing (injected fault)", null);
        var hit = Random.Shared.Next(3) > 0;
        await Backends.CacheAsync("GET", $"product:{id}", hit, ct);
        if (!hit) await Backends.QueryAsync("SELECT", "products", "SELECT * FROM products WHERE id = $1", 3, 10, ct);
        if (id > 25)
        {
            log.Event(LogLevel.Warning, $"product {id} not found", ("error_code", "PRODUCT_NOT_FOUND"), ("product_id", id));
            return Results.NotFound(new { error_code = "PRODUCT_NOT_FOUND", message = $"product {id} not found" });
        }
        return Results.Ok(new { id, name = $"Product {id}", price = 100 + id * 7 });
    }

    private static async Task<IResult> SearchAsync(string? q, FaultInjector faults, ILoggerFactory loggers, CancellationToken ct)
    {
        if (await faults.ApplyAsync("catalog", ct))
            return Fail(loggers.CreateLogger("KomutaTestApp.Catalog"), Activity.Current, 503, "FAULT_INJECTED", "catalog is failing (injected fault)", null);
        Activity.Current?.SetTag("app.search.query", q);
        await Backends.QueryAsync("SELECT", "products", "SELECT id, name FROM products WHERE name ILIKE '%' || $1 || '%' LIMIT 20", 8, 40, ct);
        return Results.Ok(new { query = q, hits = q == "zzz-yok" ? 0 : Random.Shared.Next(1, 20) });
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    internal static IResult Fail(ILogger log, Activity? span, int status, string errorCode, string message, string? orderId,
        Exception? exception = null, LogLevel? level = null)
    {
        span?.SetTag("error.type", errorCode);
        span?.SetTag("app.error_code", errorCode);
        if (status >= 500) span?.SetStatus(ActivityStatusCode.Error, $"{errorCode}: {message}");
        log.Event(level ?? (status >= 500 ? LogLevel.Error : LogLevel.Warning), exception, message,
            ("error_code", errorCode), ("order_id", orderId), ("http.status", status));
        return Results.Json(new { error_code = errorCode, message, order_id = orderId, traceId = span?.TraceId.ToHexString() }, statusCode: status);
    }

    private static string Normalize(string? value, string[] allowed)
    {
        var v = (value ?? "none").Trim().ToLowerInvariant();
        return allowed.Contains(v) ? v : "none";
    }
}

/// <summary>
/// The order-created queue. Publishing is a PRODUCER span inside the order trace;
/// the consumer picks the message up on a background worker as a CONSUMER span in
/// the same trace and calls the notification service.
/// </summary>
public sealed class OrderQueue
{
    private readonly Channel<OrderCreatedMessage> _channel = Channel.CreateBounded<OrderCreatedMessage>(
        new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.DropOldest });

    internal ChannelReader<OrderCreatedMessage> Reader => _channel.Reader;

    public void Publish(string orderId)
    {
        using var span = AppTelemetry.Source.StartActivity("orders.created publish", ActivityKind.Producer);
        span?.SetTag("app.component", Components.Queue);
        span?.SetTag("messaging.system", "rabbitmq");
        span?.SetTag("messaging.operation.type", "publish");
        span?.SetTag("messaging.destination.name", "orders.created");
        span?.SetTag("app.order.id", orderId);
        var context = span?.Context ?? Activity.Current?.Context ?? default;
        _channel.Writer.TryWrite(new OrderCreatedMessage(orderId, context, RequestContext.RequestId));
    }
}

public sealed class OrderNotificationWorker(OrderQueue queue, ShopClient shop, ILogger<OrderNotificationWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var message in queue.Reader.ReadAllAsync(stoppingToken))
        {
            RequestContext.RequestId = message.RequestId;
            using var span = AppTelemetry.Source.StartActivity("orders.created process", ActivityKind.Consumer, message.Producer);
            span?.SetTag("app.component", Components.Queue);
            span?.SetTag("messaging.system", "rabbitmq");
            span?.SetTag("messaging.operation.type", "process");
            span?.SetTag("messaging.destination.name", "orders.created");
            span?.SetTag("app.order.id", message.OrderId);
            try
            {
                await Task.Delay(Random.Shared.Next(10, 30), stoppingToken);
                await shop.PostAsync("/svc/notify", new NotifyRequest(message.OrderId, "order-confirmation"), stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                span?.AddException(ex);
                span?.SetStatus(ActivityStatusCode.Error, ex.Message);
                logger.Event(LogLevel.Error, ex, "order notification failed", ("order_id", message.OrderId), ("error_code", "NOTIFY_FAILED"));
            }
        }
    }
}
