using System.Text.Json;
using System.Threading.Channels;

namespace KomutaTestApp.Telemetry;

/// <summary>
/// Fan-out of live events (logs, finished traces, per-second stats) to every
/// connected demo console over Server-Sent Events. Slow subscribers drop the
/// oldest events instead of blocking the request path.
/// </summary>
public sealed class LiveFeed
{
    private readonly Lock _gate = new();
    private readonly List<Channel<string>> _subscribers = [];

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public int SubscriberCount
    {
        get { lock (_gate) return _subscribers.Count; }
    }

    public void Publish(string eventName, object payload)
    {
        Channel<string>[] targets;
        lock (_gate)
        {
            if (_subscribers.Count == 0) return;
            targets = [.. _subscribers];
        }

        var frame = $"event: {eventName}\ndata: {JsonSerializer.Serialize(payload, Json)}\n\n";
        foreach (var channel in targets) channel.Writer.TryWrite(frame);
    }

    public async Task StreamAsync(HttpContext context, CancellationToken cancellationToken)
    {
        var channel = Channel.CreateBounded<string>(new BoundedChannelOptions(512)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
        });
        lock (_gate) _subscribers.Add(channel);

        var response = context.Response;
        response.Headers.ContentType = "text/event-stream";
        response.Headers.CacheControl = "no-cache, no-transform";
        response.Headers["X-Accel-Buffering"] = "no";
        context.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpResponseBodyFeature>()?.DisableBuffering();

        try
        {
            await response.WriteAsync("retry: 3000\n: connected\n\n", cancellationToken);
            await response.Body.FlushAsync(cancellationToken);

            using var heartbeat = new PeriodicTimer(TimeSpan.FromSeconds(15));
            var heartbeatTask = heartbeat.WaitForNextTickAsync(cancellationToken).AsTask();
            Task<bool>? readTask = null;
            while (!cancellationToken.IsCancellationRequested)
            {
                readTask ??= channel.Reader.WaitToReadAsync(cancellationToken).AsTask();
                var done = await Task.WhenAny(readTask, heartbeatTask);
                if (done == heartbeatTask)
                {
                    if (!await heartbeatTask) break;
                    await response.WriteAsync(": ping\n\n", cancellationToken);
                    await response.Body.FlushAsync(cancellationToken);
                    heartbeatTask = heartbeat.WaitForNextTickAsync(cancellationToken).AsTask();
                    continue;
                }

                var hasData = await readTask;
                readTask = null;
                if (!hasData) break;
                while (channel.Reader.TryRead(out var frame))
                    await response.WriteAsync(frame, cancellationToken);
                await response.Body.FlushAsync(cancellationToken);
            }
        }
        catch (OperationCanceledException)
        {
            // Client went away.
        }
        finally
        {
            lock (_gate) _subscribers.Remove(channel);
        }
    }
}
