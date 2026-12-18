namespace KomutaTestApp.Security;

public sealed record FloodRequest(int? Rate, int? DurationSec);

/// <summary>The security lab's API, under /demo/security.</summary>
public static class SecurityEndpoints
{
    public static void MapSecurity(this IEndpointRouteBuilder app)
    {
        var security = app.MapGroup("/demo/security");

        security.MapGet("/", (SecurityLab lab) => Results.Ok(new
        {
            environment = SecurityEnvironment.Snapshot(),
            groups = SecurityCatalog.Groups,
            scenarios = SecurityCatalog.All.Select(s => new
            {
                s.Id, s.Group, s.Title, s.Story, s.Expect, s.Severity, s.Technique, s.Needs,
                missing = SecurityEnvironment.Missing(s),
            }),
            last = lab.LastResults,
            flood = lab.FloodSnapshot(),
        }));

        security.MapPost("/{id}/run", async (string id, SecurityLab lab, CancellationToken ct) =>
            SecurityCatalog.Find(id) is { } scenario
                ? Results.Ok(await lab.RunAsync(scenario, ct))
                : Results.NotFound(new { error_code = "UNKNOWN_SCENARIO", message = $"no security scenario '{id}'" }));

        // The script the curl | sh scenario downloads. It only prints.
        security.MapGet("/payload.sh", () => Results.Text(
            "echo 'komuta demo payload: harmless, it only prints'\nid -u\n", "text/x-shellscript"));

        security.MapGet("/flood", (SecurityLab lab) => Results.Ok(lab.FloodSnapshot()));
        security.MapPost("/flood", async (FloodRequest? body, SecurityLab lab, CancellationToken ct) =>
            Results.Ok(await lab.StartFloodAsync(body?.Rate ?? 25, body?.DurationSec ?? 720, ct)));
        security.MapDelete("/flood", (SecurityLab lab) => Results.Ok(lab.StopFlood()));
    }
}
