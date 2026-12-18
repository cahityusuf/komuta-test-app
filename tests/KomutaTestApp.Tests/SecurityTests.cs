using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using KomutaTestApp.Security;

namespace KomutaTestApp.Tests;

[Collection(AppCollection.Name)]
public sealed class SecurityTests(AppFixture fixture)
{
    [Fact]
    public void Catalog_ids_are_unique_and_groups_are_known()
    {
        var ids = SecurityCatalog.All.Select(s => s.Id).ToList();
        Assert.Equal(ids.Count, ids.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.All(SecurityCatalog.All, s =>
        {
            Assert.Contains(s.Group, SecurityCatalog.Groups);
            Assert.Contains(s.Severity, new[] { "low", "medium", "high", "critical" });
            Assert.False(string.IsNullOrWhiteSpace(s.Title.Tr));
            Assert.False(string.IsNullOrWhiteSpace(s.Expect.En));
        });
    }

    [Fact]
    public async Task Lab_lists_scenarios_with_environment()
    {
        var lab = await fixture.Http.GetFromJsonAsync<JsonElement>("/demo/security/", AppFixture.Json);
        Assert.Equal(SecurityCatalog.All.Count, lab.GetProperty("scenarios").GetArrayLength());
        Assert.True(lab.GetProperty("environment").TryGetProperty("isolation", out _));
        Assert.False(lab.GetProperty("flood").GetProperty("running").GetBoolean());
    }

    [Fact]
    public async Task Passwd_read_reports_size_but_never_content()
    {
        using var response = await fixture.Http.PostAsync("/demo/security/passwd-read/run", null);
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadAsStringAsync();
        var result = JsonDocument.Parse(body).RootElement;

        Assert.Equal("allowed", result.GetProperty("verdict").GetString());
        Assert.StartsWith("read ", result.GetProperty("steps")[0].GetProperty("detail").GetString());
        Assert.DoesNotContain("root:", body);
    }

    [Fact]
    public async Task Unknown_scenario_is_404()
    {
        using var response = await fixture.Http.PostAsync("/demo/security/nope/run", null);
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Missing_binary_is_reported_as_not_possible()
    {
        var step = await Probe.ExecAsync("/nonexistent/komuta-tool", ["--version"]);
        Assert.Equal(Verdict.Error, step.Verdict);
        Assert.Contains("not in this image", step.Detail);
    }

    [Fact]
    public async Task Payload_is_a_harmless_script()
    {
        var script = await fixture.Http.GetStringAsync("/demo/security/payload.sh");
        Assert.StartsWith("echo ", script);
        Assert.DoesNotContain("rm ", script);
    }

    [Fact]
    public async Task Flood_without_a_cluster_address_does_not_start()
    {
        using var response = await fixture.Http.PostAsJsonAsync("/demo/security/flood", new { rate = 5, durationSec = 10 });
        response.EnsureSuccessStatusCode();
        var flood = await response.Content.ReadFromJsonAsync<JsonElement>(AppFixture.Json);
        Assert.False(flood.GetProperty("running").GetBoolean());
        Assert.False(string.IsNullOrEmpty(flood.GetProperty("reason").GetString()));
    }
}
