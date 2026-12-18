namespace KomutaTestApp.Telemetry;

/// <summary>
/// Logical components of the simulated shop. They all run in this one process, so
/// Komuta sees a single service; the <c>app.component</c> span attribute is what
/// lets the demo console (and a Komuta trace view) tell the hops apart.
/// </summary>
public static class Components
{
    public const string Unknown = "";
    public const string Storefront = "storefront";
    public const string OrderApi = "order-api";
    public const string CatalogApi = "catalog-api";
    public const string Inventory = "inventory";
    public const string Payment = "payment";
    public const string PaymentProvider = "payment-provider";
    public const string Postgres = "postgres";
    public const string Redis = "redis";
    public const string Queue = "queue";
    public const string Notification = "notification";
    public const string StockSync = "stock-sync";
    public const string Platform = "platform";

    public static string ForPath(string path) => path switch
    {
        _ when path.StartsWith("/shop/", StringComparison.Ordinal) => OrderApi,
        _ when path.StartsWith("/svc/inventory", StringComparison.Ordinal) => Inventory,
        _ when path.StartsWith("/svc/payment", StringComparison.Ordinal) => Payment,
        _ when path.StartsWith("/svc/notify", StringComparison.Ordinal) => Notification,
        _ when path.StartsWith("/api/", StringComparison.Ordinal) => CatalogApi,
        _ when path.StartsWith("/jobs/", StringComparison.Ordinal) => StockSync,
        _ => Platform,
    };

    /// <summary>Requests the console's KPIs count: the entry points, not internal hops.</summary>
    public static bool IsEntryPoint(string component) => component is OrderApi or CatalogApi or StockSync;
}
