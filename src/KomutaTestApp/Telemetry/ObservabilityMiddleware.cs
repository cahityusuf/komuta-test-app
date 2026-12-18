using System.Diagnostics;

namespace KomutaTestApp.Telemetry;

/// <summary>
/// Runs first for every request:
/// <list type="bullet">
/// <item>request id in/out (X-Request-Id), trace id out (X-Trace-Id, traceresponse);</item>
/// <item>names the server span after its route and tags its logical component;</item>
/// <item>turns an unhandled exception into an error span with an exception event,
/// one log record with the whole stack (UNHANDLED_EXCEPTION) and a 500 problem response;</item>
/// <item>writes one access log line per business request (5xx error, 4xx warn).</item>
/// </list>
/// Health checks, static files and the console's own telemetry reads are kept out of
/// the in-app trace store and the access log.
/// </summary>
public sealed class ObservabilityMiddleware(RequestDelegate next, ILogger<ObservabilityMiddleware> logger)
{
    public async Task InvokeAsync(HttpContext context)
    {
        var request = context.Request;
        var path = request.Path.Value ?? "/";
        var activity = Activity.Current;
        var quiet = IsQuiet(request.Method, path);

        if (quiet)
        {
            activity?.SetCustomProperty(TraceStore.SkipProperty, true);
            await next(context);
            return;
        }

        var requestId = request.Headers[RequestContext.HeaderName].ToString();
        if (string.IsNullOrWhiteSpace(requestId) || requestId.Length > 100) requestId = Guid.NewGuid().ToString();
        RequestContext.RequestId = requestId;

        // The console's own control calls (run scenario, chaos, load) start fresh
        // traces for the work they trigger; the control request itself is noise in
        // the console, so it stays out of the trace buffer and logs at debug.
        var control = path.StartsWith("/demo/", StringComparison.Ordinal);
        if (control) activity?.SetCustomProperty(TraceStore.SkipProperty, true);

        var component = Components.ForPath(path);
        if (activity is not null)
        {
            activity.SetTag("app.component", component);
            activity.SetTag("app.request_id", requestId);
            activity.SetTag("http.request.method", request.Method);
            activity.SetTag("url.path", path);
            activity.SetTag("url.scheme", request.Scheme);
            if (Header(request, Shop.ShopClient.ScenarioHeader) is { } scenario) activity.SetTag("app.scenario", scenario);
            if (Header(request, Shop.ShopClient.TriggerHeader) is { } trigger) activity.SetTag("app.trigger", trigger);
        }

        context.Response.OnStarting(() =>
        {
            context.Response.Headers[RequestContext.HeaderName] = requestId;
            if (activity is not null)
            {
                context.Response.Headers["X-Trace-Id"] = activity.TraceId.ToHexString();
                context.Response.Headers["traceresponse"] = $"00-{activity.TraceId.ToHexString()}-{activity.SpanId.ToHexString()}-01";
            }
            return Task.CompletedTask;
        });

        var started = Stopwatch.GetTimestamp();
        try
        {
            await next(context);
        }
        catch (Exception ex) when (!context.RequestAborted.IsCancellationRequested)
        {
            activity?.AddException(ex);
            activity?.SetStatus(ActivityStatusCode.Error, ex.Message);
            logger.Event(LogLevel.Error, ex, $"unhandled exception: {ex.GetType().Name}: {ex.Message}",
                ("error_code", "UNHANDLED_EXCEPTION"),
                ("http.method", request.Method),
                ("http.path", path),
                ("app.component", component));

            if (!context.Response.HasStarted)
            {
                context.Response.Clear();
                context.Response.StatusCode = StatusCodes.Status500InternalServerError;
                await context.Response.WriteAsJsonAsync(new
                {
                    error_code = "UNHANDLED_EXCEPTION",
                    message = "internal server error",
                    exception = ex.GetType().FullName,
                    traceId = activity?.TraceId.ToHexString(),
                    requestId,
                });
            }
        }
        finally
        {
            var status = context.Response.StatusCode;
            var route = (context.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText;
            if (activity is not null)
            {
                activity.DisplayName = $"{request.Method} {route ?? path}";
                if (route is not null) activity.SetTag("http.route", route);
                activity.SetTag("http.response.status_code", status);
                if (status >= 500 && activity.Status != ActivityStatusCode.Error)
                    activity.SetStatus(ActivityStatusCode.Error, $"HTTP {status}");
            }

            var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            var level = status >= 500 ? LogLevel.Error : status >= 400 ? LogLevel.Warning : control ? LogLevel.Debug : LogLevel.Information;
            logger.Event(level, $"{request.Method} {path} {status} {elapsed:0}ms",
                ("http.method", request.Method),
                ("http.path", path),
                ("http.route", route),
                ("http.status", status),
                ("duration_ms", Math.Round(elapsed, 1)),
                ("app.component", component));
        }
    }

    internal static bool IsQuiet(string method, string path) =>
        path is "/healthz" or "/readyz" or "/favicon.ico"
        || path.StartsWith("/demo/telemetry", StringComparison.Ordinal)
        || (method == HttpMethods.Get && !path.StartsWith("/api/", StringComparison.Ordinal)
                                      && !path.StartsWith("/shop/", StringComparison.Ordinal)
                                      && !path.StartsWith("/demo/", StringComparison.Ordinal)
                                      && !path.StartsWith("/svc/", StringComparison.Ordinal));

    private static string? Header(HttpRequest request, string name)
    {
        var value = request.Headers[name].ToString();
        return string.IsNullOrWhiteSpace(value) || value.Length > 64 ? null : value;
    }
}
