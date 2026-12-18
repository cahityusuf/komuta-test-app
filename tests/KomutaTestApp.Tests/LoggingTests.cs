using System.Diagnostics;
using System.Text.Json;
using KomutaTestApp.Telemetry;
using Microsoft.Extensions.Logging;

namespace KomutaTestApp.Tests;

public sealed class LoggingTests
{
    [Fact]
    public void Json_line_has_flat_komuta_fields()
    {
        using var source = new ActivitySource("KomutaTestApp.Tests.Logging");
        using var listener = new ActivityListener
        {
            ShouldListenTo = s => s.Name == source.Name,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
        };
        ActivitySource.AddActivityListener(listener);
        using var activity = source.StartActivity("test")!;

        RequestContext.RequestId = "req-1";
        Exception error;
        try { throw new InvalidOperationException("boom"); }
        catch (InvalidOperationException ex) { error = ex; }

        var line = JsonLineFormatter.Format(LogLevel.Critical, "KomutaTestApp.Test", "it broke", error,
            new Dictionary<string, object?> { ["error_code"] = "TEST_ERROR", ["count"] = 3, ["SpanId"] = "hosting-noise" }, activity);

        Assert.DoesNotContain('\n', line);
        using var json = JsonDocument.Parse(line);
        var root = json.RootElement;
        Assert.Equal("fatal", root.GetProperty("level").GetString());
        Assert.Equal("it broke", root.GetProperty("msg").GetString());
        Assert.Equal(activity.TraceId.ToHexString(), root.GetProperty("trace_id").GetString());
        Assert.Equal(activity.SpanId.ToHexString(), root.GetProperty("span_id").GetString());
        Assert.Equal("req-1", root.GetProperty("request_id").GetString());
        Assert.Equal("TEST_ERROR", root.GetProperty("error_code").GetString());
        Assert.Equal(3, root.GetProperty("count").GetInt32());
        Assert.Equal("System.InvalidOperationException", root.GetProperty("error.type").GetString());
        Assert.Contains("boom", root.GetProperty("stack").GetString());
        Assert.True(root.TryGetProperty("service", out _));
        Assert.True(root.TryGetProperty("version", out _));
        Assert.False(root.TryGetProperty("SpanId", out _));
        RequestContext.RequestId = null;
    }

    [Fact]
    public void Non_ascii_text_is_written_as_is()
    {
        var line = JsonLineFormatter.Format(LogLevel.Information, "c", "sipariş alındı: ödeme +3", null, new(), null);
        Assert.Contains("sipariş alındı: ödeme +3", line);
    }

    [Theory]
    [InlineData("service.name=checkout,komuta.service_id=abc%2D1", "checkout", "abc-1")]
    [InlineData("", null, null)]
    public void Resource_attributes_are_parsed(string raw, string? name, string? id)
    {
        var parsed = AppInfo.ParseResourceAttributes(raw);
        Assert.Equal(name, parsed.GetValueOrDefault("service.name"));
        Assert.Equal(id, parsed.GetValueOrDefault("komuta.service_id"));
    }

    [Fact]
    public void Percentile_interpolates()
    {
        Assert.Equal(0, RequestStats.Percentile([], 0.95));
        Assert.Equal(50.5, RequestStats.Percentile([.. Enumerable.Range(1, 100).Select(i => (double)i)], 0.5), 3);
    }
}

public class AgentInfoTests
{
    [Fact]
    public void Keeps_own_source_when_agent_lists_it_or_lists_nothing()
    {
        Assert.Equal(("KomutaTestApp", "default"), AppTelemetry.ChooseSource(null, []));
        Assert.Equal(("KomutaTestApp", "listed"), AppTelemetry.ChooseSource(null, ["DevOpsZon", "KomutaTestApp"]));
        Assert.Equal(("KomutaTestApp", "listed"), AppTelemetry.ChooseSource(null, ["Komuta*"]));
    }

    [Fact]
    public void Adopts_an_exported_source_when_the_list_leaves_the_app_out()
    {
        Assert.Equal(("Komuta.Platform", "adopted"), AppTelemetry.ChooseSource(null, ["DevOpsZon", "Komuta.Platform"]));
        Assert.Equal(("DevOpsZon", "adopted"), AppTelemetry.ChooseSource(null, ["DevOpsZon"]));
        Assert.Equal(("Shop", "override"), AppTelemetry.ChooseSource("Shop", ["DevOpsZon"]));
    }

    [Fact]
    public void Finds_agent_home_from_startup_hook()
    {
        var sep = Path.PathSeparator;
        Assert.Equal("/otel-auto-instrumentation-dotnet",
            AgentInfo.ResolveHome(null, $"/other/hook.dll{sep}/otel-auto-instrumentation-dotnet/net/OpenTelemetry.AutoInstrumentation.StartupHook.dll"));
        Assert.Equal("/explicit", AgentInfo.ResolveHome("/explicit", null));
        Assert.Null(AgentInfo.ResolveHome(null, "/other/hook.dll"));
    }
}

public class CustomerHttpTests
{
    [Fact]
    public void Parses_a_chunked_json_response_with_its_trace_id()
    {
        var raw = System.Text.Encoding.ASCII.GetBytes(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nX-Trace-Id: abc123\r\n\r\n" +
            "c\r\n{\"error_code\r\n" + "17\r\n\":\"PAYMENT_DECLINED\"}  \r\n" + "0\r\n\r\n");
        var response = KomutaTestApp.Shop.CustomerHttp.Parse(raw);
        Assert.Equal(502, response.Status);
        Assert.Equal("PAYMENT_DECLINED", response.ErrorCode);
        Assert.Equal("abc123", response.TraceId);
    }

    [Fact]
    public void Parses_a_plain_response()
    {
        var raw = System.Text.Encoding.ASCII.GetBytes("HTTP/1.1 201 Created\r\nContent-Length: 13\r\n\r\n{\"id\":\"o-1\"}\n");
        var response = KomutaTestApp.Shop.CustomerHttp.Parse(raw);
        Assert.Equal(201, response.Status);
        Assert.True(response.IsSuccess);
        Assert.Null(response.TraceId);
    }
}
