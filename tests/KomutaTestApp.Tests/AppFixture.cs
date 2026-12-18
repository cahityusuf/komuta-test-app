using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

namespace KomutaTestApp.Tests;

/// <summary>
/// The real app on a real Kestrel socket (port 0). TestServer is not used on purpose:
/// the shop's hops call each other over loopback HTTP, and trace-context propagation
/// is part of what these tests check.
/// </summary>
public sealed class AppFixture : IAsyncLifetime
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public WebApplication App { get; private set; } = null!;
    public HttpClient Http { get; private set; } = null!;

    public async Task InitializeAsync()
    {
        App = KomutaApp.Build(["--urls", "http://127.0.0.1:0", "--environment", "Testing"]);
        await App.StartAsync();
        var address = App.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        Http = new HttpClient { BaseAddress = new Uri(address), Timeout = TimeSpan.FromSeconds(30) };
    }

    public async Task DisposeAsync()
    {
        Http.Dispose();
        await App.StopAsync();
        await App.DisposeAsync();
    }

    public async Task<JsonElement> RunScenarioAsync(string id)
    {
        using var response = await Http.PostAsync($"/demo/scenarios/{id}/run", null);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonElement>(Json);
    }

    public T Service<T>() where T : notnull => App.Services.GetRequiredService<T>();
}

[CollectionDefinition(Name)]
public sealed class AppCollection : ICollectionFixture<AppFixture>
{
    public const string Name = "app";
}
