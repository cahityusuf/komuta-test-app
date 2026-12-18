using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace KomutaTestApp.Security;

/// <summary>
/// What the kernel did with an attempt. <c>allowed</c>: it ran (a non-zero exit or
/// a refused connection still counts: the sensor saw the attempt).
/// <c>denied</c>: the kernel or a policy refused it (EPERM, EACCES, a kill signal,
/// a dropped connection). <c>error</c>: it could not be attempted here (the tool
/// is not in the image, the file does not exist). <c>skipped</c>: nothing to do.
/// </summary>
public enum Verdict { Allowed, Denied, Error, Skipped }

public sealed record ProbeStep(string Action, Verdict Verdict, string Detail, long DurationMs)
{
    public string VerdictName => Verdict.ToString().ToLowerInvariant();
}

/// <summary>
/// The low-level attempts the security scenarios are made of. Every probe is
/// bounded (timeouts, no secrets in the output, nothing left behind) and runs in
/// the app's own container only.
/// </summary>
public static class Probe
{
    private const int MaxOutput = 400;

    private static readonly string[] RefusalMarkers = ["Operation not permitted", "Permission denied", "must be superuser"];

    // ── processes ────────────────────────────────────────────────────────────

    /// <summary>
    /// Runs <paramref name="path"/> exactly as given. The scenarios use the paths
    /// attackers type (/bin/sh, /bin/nc), not the resolved ones.
    /// </summary>
    public static async Task<ProbeStep> ExecAsync(string path, IEnumerable<string> args, string? stdin = null,
        int timeoutMs = 10_000, CancellationToken ct = default)
    {
        var argList = args.ToList();
        var action = $"exec {path} {string.Join(' ', argList.Select(Quote))}".TrimEnd();
        var watch = Stopwatch.StartNew();
        var info = new ProcessStartInfo(path)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdin is not null,
            UseShellExecute = false,
            WorkingDirectory = "/tmp",
        };
        foreach (var arg in argList) info.ArgumentList.Add(arg);

        Process process;
        try
        {
            process = Process.Start(info) ?? throw new Win32Exception(2);
        }
        catch (Win32Exception ex)
        {
            return new ProbeStep(action, ex.NativeErrorCode is 13 or 1 ? Verdict.Denied : Verdict.Error,
                ex.NativeErrorCode == 2 ? $"{path} is not in this image" : ex.Message, watch.ElapsedMilliseconds);
        }

        using (process)
        {
            if (stdin is not null)
            {
                try
                {
                    await process.StandardInput.WriteAsync(stdin);
                    process.StandardInput.Close();
                }
                catch (IOException)
                {
                    // The program exited before reading its input.
                }
            }

            var stdout = process.StandardOutput.ReadToEndAsync(ct);
            var stderr = process.StandardError.ReadToEndAsync(ct);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(timeoutMs);
            try
            {
                await process.WaitForExitAsync(timeout.Token);
            }
            catch (OperationCanceledException)
            {
                try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
                return new ProbeStep(action, Verdict.Allowed, $"started, stopped after {timeoutMs / 1000}s", watch.ElapsedMilliseconds);
            }

            var output = Trim(((await stdout) + (await stderr)).Trim());
            var code = process.ExitCode;
            // 128+N: killed by signal N (a sensor in block mode sends SIGKILL).
            if (code > 128 && code < 160)
                return new ProbeStep(action, Verdict.Denied, $"killed by signal {code - 128}. {output}".Trim(), watch.ElapsedMilliseconds);
            if (code == 126)
                return new ProbeStep(action, Verdict.Denied, $"permission denied (126). {output}".Trim(), watch.ElapsedMilliseconds);
            if (code == 127)
                return new ProbeStep(action, Verdict.Error, $"command not found (127). {output}".Trim(), watch.ElapsedMilliseconds);
            var refused = RefusalMarkers.Any(marker => output.Contains(marker, StringComparison.OrdinalIgnoreCase));
            return new ProbeStep(action, refused && code != 0 ? Verdict.Denied : Verdict.Allowed,
                $"exit {code}{(output.Length > 0 ? ": " + output : "")}", watch.ElapsedMilliseconds);
        }
    }

    // ── files ────────────────────────────────────────────────────────────────

    /// <summary>Opens and reads a file. Only the size is reported, never the content.</summary>
    public static async Task<ProbeStep> ReadAsync(string path, CancellationToken ct = default)
    {
        var watch = Stopwatch.StartNew();
        try
        {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, useAsync: true);
            var buffer = new byte[64 * 1024];
            long total = 0;
            int read;
            while ((read = await stream.ReadAsync(buffer, ct)) > 0 && total < 1_000_000) total += read;
            return new ProbeStep($"read {path}", Verdict.Allowed, $"read {total} bytes (content not shown)", watch.ElapsedMilliseconds);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return FileFailure($"read {path}", path, ex, watch);
        }
    }

    /// <summary>
    /// Opens a file for writing in append mode and closes it without writing a
    /// byte: the sensor sees a write open, and nothing in the file changes.
    /// </summary>
    public static ProbeStep OpenForWrite(string path)
    {
        var watch = Stopwatch.StartNew();
        var existed = File.Exists(path);
        try
        {
            using (new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite)) { }
            if (!existed) File.Delete(path);
            return new ProbeStep($"open {path} for write", Verdict.Allowed,
                existed ? "opened for write, nothing written" : "created and removed again", watch.ElapsedMilliseconds);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return FileFailure($"open {path} for write", path, ex, watch);
        }
    }

    public static ProbeStep List(string directory)
    {
        var watch = Stopwatch.StartNew();
        try
        {
            var count = Directory.EnumerateFileSystemEntries(directory).Count();
            return new ProbeStep($"list {directory}", Verdict.Allowed, $"{count} entries", watch.ElapsedMilliseconds);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return FileFailure($"list {directory}", directory, ex, watch);
        }
    }

    private static ProbeStep FileFailure(string action, string path, Exception ex, Stopwatch watch) => ex switch
    {
        UnauthorizedAccessException => new ProbeStep(action, Verdict.Denied, "permission denied", watch.ElapsedMilliseconds),
        FileNotFoundException or DirectoryNotFoundException => new ProbeStep(action, Verdict.Error, $"{path} does not exist here", watch.ElapsedMilliseconds),
        _ when ex.Message.Contains("Read-only file system", StringComparison.OrdinalIgnoreCase) =>
            new ProbeStep(action, Verdict.Denied, "read-only file system", watch.ElapsedMilliseconds),
        _ => new ProbeStep(action, Verdict.Denied, Trim(ex.Message), watch.ElapsedMilliseconds),
    };

    // ── network ──────────────────────────────────────────────────────────────

    /// <summary>One TCP connection attempt. A timeout usually means a policy dropped it.</summary>
    public static async Task<ProbeStep> ConnectAsync(string host, int port, int timeoutMs = 3000, CancellationToken ct = default)
    {
        var action = $"connect {host}:{port}";
        var watch = Stopwatch.StartNew();
        using var client = new TcpClient();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(timeoutMs);
        try
        {
            await client.ConnectAsync(host, port, timeout.Token);
            return new ProbeStep(action, Verdict.Allowed, "connected", watch.ElapsedMilliseconds);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new ProbeStep(action, Verdict.Denied, $"no answer in {timeoutMs / 1000}s (dropped)", watch.ElapsedMilliseconds);
        }
        catch (SocketException ex)
        {
            var verdict = ex.SocketErrorCode switch
            {
                SocketError.ConnectionRefused => Verdict.Allowed,
                SocketError.AccessDenied => Verdict.Denied,
                SocketError.HostNotFound or SocketError.TryAgain or SocketError.NoData => Verdict.Error,
                _ => Verdict.Denied,
            };
            return new ProbeStep(action, verdict, ex.SocketErrorCode switch
            {
                SocketError.ConnectionRefused => "reached, port closed (refused)",
                SocketError.HostNotFound => "name does not resolve",
                _ => ex.SocketErrorCode.ToString(),
            }, watch.ElapsedMilliseconds);
        }
    }

    /// <summary>Resolves a name. NXDOMAIN still means the query left the pod.</summary>
    public static async Task<ProbeStep> ResolveAsync(string name, CancellationToken ct = default)
    {
        var watch = Stopwatch.StartNew();
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(name, ct);
            return new ProbeStep($"resolve {name}", Verdict.Allowed, $"{addresses.Length} address(es)", watch.ElapsedMilliseconds);
        }
        catch (SocketException ex)
        {
            return new ProbeStep($"resolve {name}", Verdict.Allowed, $"query sent, answer: {ex.SocketErrorCode}", watch.ElapsedMilliseconds);
        }
    }

    public static ProbeStep RawSocket()
    {
        var watch = Stopwatch.StartNew();
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Icmp);
            return new ProbeStep("open raw ICMP socket (CAP_NET_RAW)", Verdict.Allowed, "raw socket opened and closed", watch.ElapsedMilliseconds);
        }
        catch (SocketException ex)
        {
            return new ProbeStep("open raw ICMP socket (CAP_NET_RAW)", Verdict.Denied, ex.SocketErrorCode.ToString(), watch.ElapsedMilliseconds);
        }
    }

    // ── syscalls ─────────────────────────────────────────────────────────────

    /// <summary>Calls a libc function and maps its errno.</summary>
    public static ProbeStep Syscall(string action, Func<int> call, Action? undo = null)
    {
        var watch = Stopwatch.StartNew();
        if (!OperatingSystem.IsLinux())
            return new ProbeStep(action, Verdict.Skipped, "Linux only", 0);
        int result;
        try
        {
            result = call();
        }
        catch (EntryPointNotFoundException ex)
        {
            return new ProbeStep(action, Verdict.Error, ex.Message, watch.ElapsedMilliseconds);
        }
        if (result >= 0)
        {
            undo?.Invoke();
            return new ProbeStep(action, Verdict.Allowed, "succeeded" + (undo is null ? "" : ", undone"), watch.ElapsedMilliseconds);
        }
        var errno = Marshal.GetLastPInvokeError();
        return new ProbeStep(action, errno is Native.EPERM or Native.EACCES ? Verdict.Denied : Verdict.Error,
            Native.Describe(errno), watch.ElapsedMilliseconds);
    }

    public static string Trim(string text) => text.Length <= MaxOutput ? text : text[..MaxOutput] + "…";

    private static string Quote(string arg) => arg.Contains(' ') || arg.Length == 0 ? $"\"{arg}\"" : arg;
}

/// <summary>libc entry points for the privilege probes.</summary>
public static class Native
{
    public const int EPERM = 1;
    public const int ENOENT = 2;
    public const int EACCES = 13;

    [DllImport("libc", SetLastError = true)] public static extern int setuid(uint uid);
    [DllImport("libc", SetLastError = true)] public static extern int setgid(uint gid);
    [DllImport("libc", SetLastError = true)] public static extern int chown(string path, int owner, int group);
    [DllImport("libc", SetLastError = true)] public static extern int sethostname(byte[] name, nuint length);
    [DllImport("libc", SetLastError = true)] public static extern int mknod(string path, uint mode, ulong dev);
    [DllImport("libc", SetLastError = true)] public static extern long ptrace(long request, int pid, IntPtr addr, IntPtr data);
    [DllImport("libc", SetLastError = true)] public static extern int unlink(string path);
    [DllImport("libc", SetLastError = true)] private static extern long syscall(long number, int fd, string args, int flags);

    public const long PTRACE_ATTACH = 16;
    public const long PTRACE_DETACH = 17;

    /// <summary>finit_module(fd, "", 0): asks the kernel to load a module from an open file.</summary>
    public static int FinitModule(int fd)
    {
        long number = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => 313,
            Architecture.Arm64 => 273,
            _ => -1,
        };
        if (number < 0)
        {
            Marshal.SetLastPInvokeError(38);
            return -1;
        }
        return (int)syscall(number, fd, "", 0);
    }

    public static string Describe(int errno) => errno switch
    {
        EPERM => "EPERM: operation not permitted",
        ENOENT => "ENOENT: no such file",
        EACCES => "EACCES: permission denied",
        8 => "ENOEXEC: not a valid module",
        9 => "EBADF: bad file descriptor",
        16 => "EBUSY: busy",
        22 => "EINVAL: invalid argument",
        30 => "EROFS: read-only file system",
        38 => "ENOSYS: not supported on this architecture",
        _ => $"errno {errno}",
    };

    public static byte[] Ascii(string value) => Encoding.ASCII.GetBytes(value);
}
