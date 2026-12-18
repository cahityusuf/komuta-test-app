using System.Globalization;

namespace KomutaTestApp.Telemetry;

/// <summary>
/// Per-second request counters for the console's KPI strip (RPS, error rate,
/// latency percentiles), built from the entry-point server spans.
/// </summary>
public sealed class RequestStats
{
    private const int WindowSeconds = 120;

    private sealed class Bucket
    {
        public long Second;
        public int Ok;
        public int ClientErrors;
        public int ServerErrors;
        public readonly List<double> Latencies = [];
    }

    private readonly Lock _gate = new();
    private readonly Bucket[] _buckets = Enumerable.Range(0, WindowSeconds).Select(_ => new Bucket()).ToArray();
    private long _total;
    private long _totalErrors;

    public void Record(SpanView serverSpan)
    {
        if (!Components.IsEntryPoint(serverSpan.Component)) return;
        var status = int.TryParse(serverSpan.Attributes.GetValueOrDefault("http.response.status_code"),
            NumberStyles.Integer, CultureInfo.InvariantCulture, out var code) ? code : 0;
        Record(serverSpan.Start.AddMilliseconds(serverSpan.DurationMs), status, serverSpan.DurationMs);
    }

    internal void Record(DateTimeOffset at, int status, double durationMs)
    {
        var second = at.ToUnixTimeSeconds();
        lock (_gate)
        {
            var bucket = _buckets[second % WindowSeconds];
            if (bucket.Second != second)
            {
                bucket.Second = second;
                bucket.Ok = bucket.ClientErrors = bucket.ServerErrors = 0;
                bucket.Latencies.Clear();
            }

            if (status >= 500) bucket.ServerErrors++;
            else if (status >= 400) bucket.ClientErrors++;
            else bucket.Ok++;
            if (bucket.Latencies.Count < 2000) bucket.Latencies.Add(durationMs);

            _total++;
            if (status >= 500) _totalErrors++;
        }
    }

    public object Snapshot(int seconds = 60)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var series = new List<StatPoint>(seconds);
        var latencies = new List<double>();
        int ok = 0, clientErrors = 0, serverErrors = 0;
        long total, totalErrors;

        lock (_gate)
        {
            for (var s = now - seconds + 1; s <= now; s++)
            {
                var bucket = _buckets[s % WindowSeconds];
                var live = bucket.Second == s;
                var bOk = live ? bucket.Ok : 0;
                var b4 = live ? bucket.ClientErrors : 0;
                var b5 = live ? bucket.ServerErrors : 0;
                var p95 = live && bucket.Latencies.Count > 0 ? Percentile([.. bucket.Latencies], 0.95) : 0;
                series.Add(new StatPoint(s, bOk, b4, b5, Math.Round(p95, 1)));
                ok += bOk;
                clientErrors += b4;
                serverErrors += b5;
                if (live) latencies.AddRange(bucket.Latencies);
            }
            total = _total;
            totalErrors = _totalErrors;
        }

        var count = ok + clientErrors + serverErrors;
        var recent = latencies.Count > 0 ? latencies.ToArray() : [];
        return new
        {
            windowSeconds = seconds,
            requests = count,
            rps = Math.Round(series.TakeLast(10).Sum(p => p.Ok + p.ClientErrors + p.ServerErrors) / 10.0, 2),
            errorRate = count == 0 ? 0 : Math.Round(serverErrors / (double)count, 4),
            clientErrors,
            serverErrors,
            p50 = Math.Round(Percentile(recent, 0.50), 1),
            p95 = Math.Round(Percentile(recent, 0.95), 1),
            p99 = Math.Round(Percentile(recent, 0.99), 1),
            total,
            totalErrors,
            series,
        };
    }

    public readonly record struct StatPoint(long T, int Ok, int ClientErrors, int ServerErrors, double P95);

    internal static double Percentile(double[] values, double q)
    {
        if (values.Length == 0) return 0;
        Array.Sort(values);
        var rank = q * (values.Length - 1);
        var lo = (int)Math.Floor(rank);
        var hi = (int)Math.Ceiling(rank);
        return lo == hi ? values[lo] : values[lo] + (values[hi] - values[lo]) * (rank - lo);
    }
}
