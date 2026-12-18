using System.Diagnostics;
using System.Globalization;

namespace KomutaTestApp.Telemetry;

public sealed record SpanEventView(string Name, DateTimeOffset Time, Dictionary<string, string?> Attributes);

public sealed record SpanView(
    string TraceId,
    string SpanId,
    string? ParentSpanId,
    string Name,
    string Kind,
    string Source,
    string Component,
    DateTimeOffset Start,
    double DurationMs,
    string Status,
    string? StatusDescription,
    Dictionary<string, string?> Attributes,
    List<SpanEventView> Events);

public sealed record TraceSummary(
    string TraceId,
    string RootName,
    DateTimeOffset Start,
    double DurationMs,
    string Status,
    int? HttpStatus,
    int SpanCount,
    int ErrorCount,
    string? Scenario,
    string[] Components);

public sealed record TraceDetail(TraceSummary Summary, List<SpanView> Spans);

/// <summary>
/// Keeps the last finished traces in memory so the demo console can draw the same
/// spans the platform agent exports. It only listens: it never changes what is
/// exported. Sampling answers AllDataAndRecorded so the console also works where
/// no agent is attached (local runs, tests).
/// </summary>
public sealed class TraceStore : IDisposable
{
    public const string SkipProperty = "komuta.demo.skip";

    private const int MaxTraces = 200;
    private const int MaxSpansPerTrace = 400;

    // The app's own source name is resolved at startup (see AppTelemetry), so it is
    // read when the listener asks, not captured in a static: a static here would make
    // TraceStore and AppTelemetry initialise each other.
    private static readonly HashSet<string> FrameworkSources = ["Microsoft.AspNetCore", "System.Net.Http"];

    private readonly Lock _gate = new();
    private readonly Dictionary<string, List<SpanView>> _traces = new(StringComparer.Ordinal);
    private readonly LinkedList<string> _order = new();
    private readonly ActivityListener _listener;
    private readonly LiveFeed _feed;
    private readonly RequestStats _stats;

    public TraceStore(LiveFeed feed, RequestStats stats)
    {
        _feed = feed;
        _stats = stats;
        _listener = new ActivityListener
        {
            ShouldListenTo = source => FrameworkSources.Contains(source.Name) || source.Name == AppTelemetry.SourceName,
            Sample = static (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = OnStopped,
        };
        ActivitySource.AddActivityListener(_listener);
    }

    public void Dispose() => _listener.Dispose();

    private void OnStopped(Activity activity)
    {
        if (IsSkipped(activity)) return;

        var span = ToView(activity);
        var traceId = span.TraceId;
        var isRoot = activity.Parent is null && activity.ParentSpanId == default;

        lock (_gate)
        {
            if (!_traces.TryGetValue(traceId, out var spans))
            {
                spans = [];
                _traces[traceId] = spans;
                _order.AddFirst(traceId);
                while (_order.Count > MaxTraces)
                {
                    var oldest = _order.Last!.Value;
                    _order.RemoveLast();
                    _traces.Remove(oldest);
                }
            }

            if (spans.Count < MaxSpansPerTrace) spans.Add(span);
        }

        if (span.Kind == "server") _stats.Record(span);

        if (isRoot)
        {
            var summary = Get(traceId)?.Summary;
            if (summary is not null) _feed.Publish("trace", summary);
        }
    }

    private static bool IsSkipped(Activity activity)
    {
        for (var current = activity; current is not null; current = current.Parent)
        {
            if (current.GetCustomProperty(SkipProperty) is true) return true;
        }
        return false;
    }

    public TraceDetail? Get(string traceId)
    {
        List<SpanView> spans;
        lock (_gate)
        {
            if (!_traces.TryGetValue(traceId, out var stored)) return null;
            spans = [.. stored];
        }

        spans = InheritComponents(spans);
        spans.Sort((a, b) => a.Start.CompareTo(b.Start));
        return new TraceDetail(Summarize(traceId, spans), spans);
    }

    public IReadOnlyList<TraceSummary> Recent(int limit, bool scenarioOnly)
    {
        string[] ids;
        lock (_gate) ids = [.. _order];

        var result = new List<TraceSummary>(Math.Min(limit, ids.Length));
        foreach (var id in ids)
        {
            var detail = Get(id);
            if (detail is null) continue;
            if (scenarioOnly && detail.Summary.Scenario is null) continue;
            result.Add(detail.Summary);
            if (result.Count >= limit) break;
        }
        return result;
    }

    private static TraceSummary Summarize(string traceId, List<SpanView> spans)
    {
        var spanIds = spans.Select(s => s.SpanId).ToHashSet(StringComparer.Ordinal);
        var root = spans.FirstOrDefault(s => s.ParentSpanId is null)
                   ?? spans.Where(s => s.ParentSpanId is not null && !spanIds.Contains(s.ParentSpanId))
                       .OrderBy(s => s.Start).FirstOrDefault()
                   ?? spans[0];

        var start = spans.Min(s => s.Start);
        var end = spans.Max(s => s.Start.AddMilliseconds(s.DurationMs));
        var errors = spans.Count(s => s.Status == "error");
        var httpStatus = ParseInt(root.Attributes.GetValueOrDefault("http.response.status_code"))
                         ?? spans.Where(s => s.Kind == "server")
                             .Select(s => ParseInt(s.Attributes.GetValueOrDefault("http.response.status_code")))
                             .FirstOrDefault(v => v is not null);
        var scenario = spans.Select(s => s.Attributes.GetValueOrDefault("app.scenario")).FirstOrDefault(v => v is not null);

        return new TraceSummary(
            traceId,
            root.Name,
            start,
            Math.Round(Math.Max(root.DurationMs, (end - start).TotalMilliseconds), 1),
            // error: the request itself failed; warn: it succeeded (or was a 4xx) but
            // something inside failed, e.g. a retried provider call.
            root.Status == "error" || httpStatus >= 500 ? "error" : errors > 0 || httpStatus >= 400 ? "warn" : "ok",
            httpStatus,
            spans.Count,
            errors,
            scenario,
            [.. spans.Select(s => s.Component).Distinct()]);
    }

    /// <summary>Client spans from System.Net.Http carry no component; they belong to their caller.</summary>
    private static List<SpanView> InheritComponents(List<SpanView> spans)
    {
        var byId = spans.ToDictionary(s => s.SpanId, StringComparer.Ordinal);
        var result = new List<SpanView>(spans.Count);
        foreach (var span in spans)
        {
            if (span.Component != Components.Unknown)
            {
                result.Add(span);
                continue;
            }

            var component = Components.Unknown;
            var parentId = span.ParentSpanId;
            for (var hops = 0; parentId is not null && hops < 16 && byId.TryGetValue(parentId, out var parent); hops++)
            {
                if (parent.Component != Components.Unknown)
                {
                    component = parent.Component;
                    break;
                }
                parentId = parent.ParentSpanId;
            }
            result.Add(span with { Component = component == Components.Unknown ? Components.Storefront : component });
        }
        return result;
    }

    private static SpanView ToView(Activity activity)
    {
        var attributes = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var tag in activity.TagObjects)
            attributes[tag.Key] = Convert.ToString(tag.Value, CultureInfo.InvariantCulture);

        var events = activity.Events.Select(e =>
        {
            var eventAttributes = new Dictionary<string, string?>(StringComparer.Ordinal);
            foreach (var tag in e.Tags)
                eventAttributes[tag.Key] = Convert.ToString(tag.Value, CultureInfo.InvariantCulture);
            return new SpanEventView(e.Name, e.Timestamp, eventAttributes);
        }).ToList();

        var status = activity.Status switch
        {
            ActivityStatusCode.Error => "error",
            ActivityStatusCode.Ok => "ok",
            _ => "unset",
        };

        var name = activity.DisplayName;
        if (activity.Source.Name == "System.Net.Http"
            && attributes.GetValueOrDefault("url.full") is { } url
            && Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            name = $"{attributes.GetValueOrDefault("http.request.method") ?? name} {uri.AbsolutePath}";
        }

        var parentSpanId = activity.ParentSpanId == default ? null : activity.ParentSpanId.ToHexString();
        var component = attributes.GetValueOrDefault("app.component") ?? Components.Unknown;

        return new SpanView(
            activity.TraceId.ToHexString(),
            activity.SpanId.ToHexString(),
            parentSpanId,
            name,
            activity.Kind.ToString().ToLowerInvariant(),
            activity.Source.Name,
            component,
            new DateTimeOffset(activity.StartTimeUtc, TimeSpan.Zero),
            Math.Round(activity.Duration.TotalMilliseconds, 2),
            status,
            activity.StatusDescription,
            attributes,
            events);
    }

    private static int? ParseInt(string? value) =>
        int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) ? parsed : null;
}
