using System.Diagnostics;
using System.Net.Http.Json;
using KomutaTestApp.Telemetry;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;

namespace KomutaTestApp.Shop;

/// <summary>
/// The loopback address of this process. The shop's "services" call each other over
/// real HTTP, so trace context propagation, client/server span pairs and per-hop
/// latency are exactly what a multi-service system would produce.
/// </summary>
public sealed class SelfAddress(IServer server)
{
    private Uri? _baseUri;

    public Uri BaseUri => _baseUri ??= Resolve();

    private Uri Resolve()
    {
        var addresses = server.Features.Get<IServerAddressesFeature>()?.Addresses ?? [];
        var http = addresses.FirstOrDefault(a => a.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                   ?? addresses.FirstOrDefault()
                   ?? "http://127.0.0.1:8080";
        var uri = new Uri(http.Replace("://+", "://127.0.0.1").Replace("://*", "://127.0.0.1").Replace("://[::]", "://127.0.0.1"));
        var host = uri.Host is "0.0.0.0" or "localhost" or "::" ? "127.0.0.1" : uri.Host;
        return new UriBuilder(uri.Scheme, host, uri.Port).Uri;
    }
}

/// <summary>Forwards the request id to the next hop.</summary>
public sealed class RequestIdHandler : DelegatingHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (RequestContext.RequestId is { } id && !request.Headers.Contains(RequestContext.HeaderName))
            request.Headers.TryAddWithoutValidation(RequestContext.HeaderName, id);
        return base.SendAsync(request, cancellationToken);
    }
}

public sealed class ShopClient(IHttpClientFactory factory, SelfAddress self)
{
    public const string HttpClientName = "shop";

    public const string ScenarioHeader = "X-Demo-Scenario";
    public const string TriggerHeader = "X-Demo-Trigger";

    /// <summary>
    /// Sends a request into the shop the way a customer's browser does: with no trace
    /// context, so the shop endpoint's server span starts the trace. Komuta lists a
    /// trace under an endpoint only when that endpoint is the trace's root.
    /// </summary>
    public Task<ShopResponse> CustomerPostAsync(string path, object body, IReadOnlyDictionary<string, string> headers, CancellationToken cancellationToken) =>
        CustomerHttp.SendAsync(self.BaseUri, "POST", path, System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(body, body.GetType(), JsonOptions), headers, cancellationToken);

    public Task<ShopResponse> CustomerGetAsync(string path, IReadOnlyDictionary<string, string> headers, CancellationToken cancellationToken) =>
        CustomerHttp.SendAsync(self.BaseUri, "GET", path, null, headers, cancellationToken);

    private static readonly System.Text.Json.JsonSerializerOptions JsonOptions = new(System.Text.Json.JsonSerializerDefaults.Web);

    public async Task<ShopResponse> PostAsync(string path, object body, CancellationToken cancellationToken)
    {
        var client = factory.CreateClient(HttpClientName);
        using var response = await client.PostAsJsonAsync(new Uri(self.BaseUri, path), body, cancellationToken);
        return await ShopResponse.ReadAsync(response, cancellationToken);
    }

    public async Task<ShopResponse> GetAsync(string path, CancellationToken cancellationToken)
    {
        var client = factory.CreateClient(HttpClientName);
        using var response = await client.GetAsync(new Uri(self.BaseUri, path), cancellationToken);
        return await ShopResponse.ReadAsync(response, cancellationToken);
    }
}

public sealed record ShopResponse(int Status, Dictionary<string, object?>? Body, string? TraceId = null)
{
    public bool IsSuccess => Status is >= 200 and < 300;

    public string? ErrorCode => Body?.GetValueOrDefault("error_code")?.ToString();

    public string? Message => Body?.GetValueOrDefault("message")?.ToString();

    public static async Task<ShopResponse> ReadAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        Dictionary<string, object?>? body = null;
        try
        {
            if (response.Content.Headers.ContentLength != 0)
                body = await response.Content.ReadFromJsonAsync<Dictionary<string, object?>>(cancellationToken);
        }
        catch (System.Text.Json.JsonException)
        {
            body = null;
        }
        var traceId = response.Headers.TryGetValues("X-Trace-Id", out var values) ? values.FirstOrDefault() : null;
        return new ShopResponse((int)response.StatusCode, body, traceId);
    }
}

/// <summary>
/// Simulated backing services (PostgreSQL, Redis, the payment provider, SMTP).
/// Each call is a CLIENT span with OpenTelemetry semantic-convention attributes, so
/// it reads in a trace view exactly like an instrumented driver call would.
/// </summary>
public static class Backends
{
    public static async Task QueryAsync(string operation, string table, string sql, int minMs, int maxMs, CancellationToken ct)
    {
        using var span = StartDb(operation, table, sql);
        await Task.Delay(Random.Shared.Next(minMs, maxMs + 1), ct);
        span?.SetTag("db.response.returned_rows", Random.Shared.Next(1, 25));
    }

    public static Activity? StartDb(string operation, string table, string sql)
    {
        var span = AppTelemetry.Source.StartActivity($"{operation} shop.{table}", ActivityKind.Client);
        if (span is null) return null;
        span.SetTag("app.component", Components.Postgres);
        span.SetTag("db.system.name", "postgresql");
        span.SetTag("db.namespace", "shop");
        span.SetTag("db.collection.name", table);
        span.SetTag("db.operation.name", operation);
        span.SetTag("db.query.text", sql);
        span.SetTag("server.address", "postgres.shop.svc");
        span.SetTag("server.port", 5432);
        span.SetTag("app.simulated", true);
        return span;
    }

    /// <summary>A statement that hits the 3 s statement_timeout (SQLSTATE 57014).</summary>
    public static async Task<Exception> TimeoutQueryAsync(string table, string sql, CancellationToken ct)
    {
        using var span = StartDb("INSERT", table, sql);
        await Task.Delay(3000, ct);
        try
        {
            throw new DbStatementTimeoutException("57014: canceling statement due to statement timeout");
        }
        catch (DbStatementTimeoutException ex)
        {
            span?.SetTag("db.response.status_code", "57014");
            span?.SetTag("error.type", ex.GetType().Name);
            span?.AddException(ex);
            span?.SetStatus(ActivityStatusCode.Error, ex.Message);
            return ex;
        }
    }

    public static async Task CacheAsync(string operation, string key, bool hit, CancellationToken ct)
    {
        using var span = AppTelemetry.Source.StartActivity($"{operation} {key.Split(':')[0]}", ActivityKind.Client);
        span?.SetTag("app.component", Components.Redis);
        span?.SetTag("db.system.name", "redis");
        span?.SetTag("db.operation.name", operation);
        span?.SetTag("db.query.text", $"{operation} {key}");
        span?.SetTag("server.address", "valkey.shop.svc");
        span?.SetTag("server.port", 6379);
        span?.SetTag("app.cache_hit", hit);
        span?.SetTag("app.simulated", true);
        await Task.Delay(Random.Shared.Next(1, 4), ct);
    }

    /// <summary>One call to the external card processor.</summary>
    public static async Task<int> PaymentProviderAsync(int status, int latencyMs, string? errorType, CancellationToken ct, int attempt = 1)
    {
        using var span = AppTelemetry.Source.StartActivity("POST api.payments.example/v1/charges", ActivityKind.Client);
        span?.SetTag("app.component", Components.PaymentProvider);
        span?.SetTag("http.request.method", "POST");
        span?.SetTag("url.full", "https://api.payments.example/v1/charges");
        span?.SetTag("server.address", "api.payments.example");
        span?.SetTag("server.port", 443);
        span?.SetTag("peer.service", "payment-provider");
        span?.SetTag("http.request.resend_count", attempt > 1 ? attempt - 1 : null);
        span?.SetTag("app.simulated", true);
        await Task.Delay(latencyMs, ct);
        span?.SetTag("http.response.status_code", status);
        if (status >= 400)
        {
            span?.SetTag("error.type", errorType ?? status.ToString(System.Globalization.CultureInfo.InvariantCulture));
            span?.SetStatus(ActivityStatusCode.Error, errorType ?? $"HTTP {status}");
        }
        return status;
    }

    public static async Task SmtpAsync(string template, CancellationToken ct)
    {
        using var span = AppTelemetry.Source.StartActivity("smtp send", ActivityKind.Client);
        span?.SetTag("app.component", Components.Notification);
        span?.SetTag("server.address", "smtp-relay.example");
        span?.SetTag("server.port", 587);
        span?.SetTag("app.email.template", template);
        span?.SetTag("app.simulated", true);
        await Task.Delay(Random.Shared.Next(40, 90), ct);
    }
}

public sealed class DbStatementTimeoutException(string message) : Exception(message);

/// <summary>
/// A minimal HTTP/1.1 client for the simulated customer. It writes the request to the
/// socket itself because the platform's tracing agent adds trace headers to every
/// HttpClient call, which would make the shop endpoint a child span instead of the
/// root of its own trace. Only used against this process's own loopback address.
/// </summary>
public static class CustomerHttp
{
    private const int MaxResponseBytes = 4 * 1024 * 1024;

    public static async Task<ShopResponse> SendAsync(Uri baseUri, string method, string path, byte[]? body,
        IReadOnlyDictionary<string, string> headers, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        var ct = timeout.Token;

        using var tcp = new System.Net.Sockets.TcpClient();
        try
        {
            await tcp.ConnectAsync(baseUri.Host, baseUri.Port, ct);
        }
        catch (System.Net.Sockets.SocketException ex)
        {
            throw new HttpRequestException(ex.Message, ex);
        }

        var stream = tcp.GetStream();
        var head = new System.Text.StringBuilder()
            .Append(method).Append(' ').Append(path).Append(" HTTP/1.1\r\n")
            .Append("Host: ").Append(baseUri.Authority).Append("\r\n")
            .Append("User-Agent: komuta-demo-customer\r\n")
            .Append("Accept: application/json\r\n")
            .Append("Connection: close\r\n");
        if (RequestContext.RequestId is { } requestId) head.Append(RequestContext.HeaderName).Append(": ").Append(requestId).Append("\r\n");
        foreach (var (name, value) in headers) head.Append(name).Append(": ").Append(value).Append("\r\n");
        if (body is not null) head.Append("Content-Type: application/json\r\nContent-Length: ").Append(body.Length).Append("\r\n");
        head.Append("\r\n");

        await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(head.ToString()), ct);
        if (body is not null) await stream.WriteAsync(body, ct);
        await stream.FlushAsync(ct);

        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await stream.ReadAsync(chunk, ct)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > MaxResponseBytes) throw new HttpRequestException("response too large");
        }

        return Parse(buffer.ToArray());
    }

    internal static ShopResponse Parse(byte[] raw)
    {
        var split = IndexOf(raw, "\r\n\r\n"u8);
        if (split < 0) throw new HttpRequestException("malformed HTTP response");

        var lines = System.Text.Encoding.ASCII.GetString(raw, 0, split).Split("\r\n");
        var statusParts = lines[0].Split(' ', 3);
        if (statusParts.Length < 2 || !int.TryParse(statusParts[1], out var status))
            throw new HttpRequestException("malformed HTTP status line");

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines.Skip(1))
        {
            var colon = line.IndexOf(':');
            if (colon > 0) headers[line[..colon].Trim()] = line[(colon + 1)..].Trim();
        }

        var payload = raw.AsSpan(split + 4);
        var content = headers.TryGetValue("Transfer-Encoding", out var te) && te.Contains("chunked", StringComparison.OrdinalIgnoreCase)
            ? Dechunk(payload)
            : payload.ToArray();

        Dictionary<string, object?>? json = null;
        if (content.Length > 0)
        {
            try
            {
                json = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, object?>>(content);
            }
            catch (System.Text.Json.JsonException)
            {
                json = null;
            }
        }

        return new ShopResponse(status, json, headers.GetValueOrDefault("X-Trace-Id"));
    }

    private static byte[] Dechunk(ReadOnlySpan<byte> data)
    {
        using var output = new MemoryStream();
        while (true)
        {
            var end = IndexOf(data, "\r\n"u8);
            if (end < 0) break;
            var sizeText = System.Text.Encoding.ASCII.GetString(data[..end]).Split(';')[0].Trim();
            if (!int.TryParse(sizeText, System.Globalization.NumberStyles.HexNumber, null, out var size) || size <= 0) break;
            data = data[(end + 2)..];
            if (data.Length < size) break;
            output.Write(data[..size]);
            data = data[Math.Min(size + 2, data.Length)..];
        }
        return output.ToArray();
    }

    private static int IndexOf(ReadOnlySpan<byte> data, ReadOnlySpan<byte> value) => data.IndexOf(value);
}
