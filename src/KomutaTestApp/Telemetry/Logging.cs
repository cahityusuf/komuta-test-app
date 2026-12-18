using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Console;

namespace KomutaTestApp.Telemetry;

/// <summary>Request id of the current logical operation (flows across awaits and loopback hops).</summary>
public static class RequestContext
{
    public const string HeaderName = "X-Request-Id";

    private static readonly AsyncLocal<string?> Current = new();

    public static string? RequestId
    {
        get => Current.Value;
        set => Current.Value = value;
    }
}

public static class LogFields
{
    /// <summary>
    /// Logs <paramref name="message"/> with flat structured fields. Field names are
    /// written as given (snake_case), which is what Komuta lifts into structured
    /// metadata: error_code, request_id, trace_id, span_id.
    /// </summary>
    public static void Event(this ILogger logger, LogLevel level, string message, params (string Key, object? Value)[] fields) =>
        logger.Event(level, null, message, fields);

    public static void Event(this ILogger logger, LogLevel level, Exception? exception, string message, params (string Key, object? Value)[] fields)
    {
        if (!logger.IsEnabled(level)) return;
        // Fields travel in the log state itself (not a scope), so the OpenTelemetry
        // agent exports them as log record attributes, and stdout gets them too.
        logger.Log(level, default, new EventState(message, fields), exception, static (state, _) => state.Message);
    }

    /// <summary>Log state: the fields plus the plain message as {OriginalFormat} (no template parsing).</summary>
    internal sealed class EventState(string message, (string Key, object? Value)[] fields) : IReadOnlyList<KeyValuePair<string, object?>>
    {
        public string Message => message;
        public int Count => fields.Length + 1;
        public KeyValuePair<string, object?> this[int index] =>
            index < fields.Length ? new(fields[index].Key, fields[index].Value) : new("{OriginalFormat}", message);
        public IEnumerator<KeyValuePair<string, object?>> GetEnumerator()
        {
            for (var i = 0; i < Count; i++) yield return this[i];
        }
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
        public override string ToString() => message;
    }

    public static string LevelName(LogLevel level) => level switch
    {
        LogLevel.Trace => "trace",
        LogLevel.Debug => "debug",
        LogLevel.Information => "info",
        LogLevel.Warning => "warn",
        LogLevel.Error => "error",
        LogLevel.Critical => "fatal",
        _ => "info",
    };

    /// <summary>ASP.NET Core's own request scope; trace_id/span_id/request_id already carry it.</summary>
    internal static readonly HashSet<string> HostingScopeKeys =
        new(StringComparer.Ordinal) { "SpanId", "TraceId", "ParentId", "ConnectionId", "RequestId", "RequestPath" };

    /// <summary>Collects state + scope key/values, skipping the template marker.</summary>
    internal static Dictionary<string, object?> Collect<TState>(TState state, IExternalScopeProvider? scopes)
    {
        var fields = new Dictionary<string, object?>(StringComparer.Ordinal);
        scopes?.ForEachScope(static (scope, target) => AddPairs(scope, target), fields);
        AddPairs(state, fields);
        return fields;
    }

    private static void AddPairs(object? source, Dictionary<string, object?> target)
    {
        if (source is IEnumerable<KeyValuePair<string, object?>> pairs)
        {
            foreach (var (key, value) in pairs)
            {
                if (key == "{OriginalFormat}" || HostingScopeKeys.Contains(key)) continue;
                target[key] = value;
            }
        }
    }
}

public sealed record LogEntry(
    long Seq,
    DateTimeOffset Time,
    string Level,
    string Category,
    string Message,
    string? TraceId,
    string? SpanId,
    Dictionary<string, string?> Fields,
    string? Exception);

/// <summary>Ring buffer of recent log lines for the console's live log panel.</summary>
public sealed class LogStore(LiveFeed feed)
{
    private const int Capacity = 500;
    private readonly Lock _gate = new();
    private readonly LinkedList<LogEntry> _entries = new();
    private long _seq;

    public void Add(LogEntry entry)
    {
        lock (_gate)
        {
            entry = entry with { Seq = ++_seq };
            _entries.AddLast(entry);
            while (_entries.Count > Capacity) _entries.RemoveFirst();
        }
        feed.Publish("log", entry);
    }

    public (long Last, List<LogEntry> Entries) Since(long since, int limit, string? traceId)
    {
        lock (_gate)
        {
            var list = _entries
                .Where(e => e.Seq > since && (traceId is null || e.TraceId == traceId))
                .TakeLast(limit)
                .ToList();
            return (_seq, list);
        }
    }
}

/// <summary>Feeds application logs (and any warning or worse) into <see cref="LogStore"/>.</summary>
public sealed class LogStoreLoggerProvider(LogStore store) : ILoggerProvider, ISupportExternalScope
{
    private readonly ConcurrentDictionary<string, Logger> _loggers = new();
    private IExternalScopeProvider _scopes = new LoggerExternalScopeProvider();

    public ILogger CreateLogger(string categoryName) => _loggers.GetOrAdd(categoryName, name => new Logger(name, this));

    public void SetScopeProvider(IExternalScopeProvider scopeProvider) => _scopes = scopeProvider;

    public void Dispose() { }

    private sealed class Logger(string category, LogStoreLoggerProvider owner) : ILogger
    {
        private readonly bool _isApp = category.StartsWith("KomutaTestApp", StringComparison.Ordinal);

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => owner._scopes.Push(state);

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None && (_isApp ? logLevel >= LogLevel.Debug : logLevel >= LogLevel.Warning);

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel)) return;
            var activity = Activity.Current;
            var fields = LogFields.Collect(state, owner._scopes)
                .ToDictionary(kv => kv.Key, kv => Convert.ToString(kv.Value, CultureInfo.InvariantCulture), StringComparer.Ordinal);
            owner.Store(new LogEntry(
                0,
                DateTimeOffset.UtcNow,
                LogFields.LevelName(logLevel),
                category,
                formatter(state, exception),
                activity?.TraceId.ToHexString(),
                activity?.SpanId.ToHexString(),
                fields,
                exception?.ToString()));
        }
    }

    private void Store(LogEntry entry) => store.Add(entry);
}

/// <summary>
/// One JSON object per line on stdout, flat fields, the same shape the Go version
/// wrote: time, level, msg, service, version, trace_id, span_id, request_id,
/// error_code and the event's own fields. Exceptions keep their whole stack in one
/// record (<c>stack</c>), so it never splits into many log lines.
/// </summary>
public sealed class JsonLineFormatter() : ConsoleFormatter(Name), ISupportExternalScope
{
    public new const string Name = "komuta-json";

    private IExternalScopeProvider? _scopes;

    public void SetScopeProvider(IExternalScopeProvider scopeProvider) => _scopes = scopeProvider;

    public override void Write<TState>(in LogEntry<TState> logEntry, IExternalScopeProvider? scopeProvider, TextWriter textWriter)
    {
        var message = logEntry.Formatter?.Invoke(logEntry.State, logEntry.Exception) ?? logEntry.State?.ToString() ?? "";
        textWriter.Write(Format(logEntry.LogLevel, logEntry.Category, message, logEntry.Exception,
            LogFields.Collect(logEntry.State, scopeProvider ?? _scopes), Activity.Current));
        textWriter.Write('\n');
    }

    private static readonly JsonWriterOptions WriterOptions = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    internal static string Format(LogLevel level, string category, string message, Exception? exception,
        Dictionary<string, object?> fields, Activity? activity)
    {
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer, WriterOptions))
        {
            json.WriteStartObject();
            json.WriteString("time", DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture));
            json.WriteString("level", LogFields.LevelName(level));
            json.WriteString("msg", message);
            json.WriteString("service", AppInfo.ServiceName);
            json.WriteString("version", AppInfo.Version);
            json.WriteString("logger", category);
            if (activity is not null)
            {
                json.WriteString("trace_id", activity.TraceId.ToHexString());
                json.WriteString("span_id", activity.SpanId.ToHexString());
            }
            if (RequestContext.RequestId is { } requestId && !fields.ContainsKey("request_id"))
                json.WriteString("request_id", requestId);

            foreach (var (key, value) in fields)
            {
                if (key is "time" or "level" or "msg" or "service" or "version" or "trace_id" or "span_id"
                    || LogFields.HostingScopeKeys.Contains(key)) continue;
                WriteValue(json, key, value);
            }

            if (exception is not null)
            {
                json.WriteString("error.type", exception.GetType().FullName);
                json.WriteString("error.message", exception.Message);
                json.WriteString("stack", exception.ToString());
            }
            json.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    private static void WriteValue(Utf8JsonWriter json, string key, object? value)
    {
        switch (value)
        {
            case null: json.WriteNull(key); break;
            case bool b: json.WriteBoolean(key, b); break;
            case int i: json.WriteNumber(key, i); break;
            case long l: json.WriteNumber(key, l); break;
            case double d when double.IsFinite(d): json.WriteNumber(key, Math.Round(d, 3)); break;
            case float f when float.IsFinite(f): json.WriteNumber(key, f); break;
            case decimal m: json.WriteNumber(key, m); break;
            default: json.WriteString(key, Convert.ToString(value, CultureInfo.InvariantCulture)); break;
        }
    }
}
