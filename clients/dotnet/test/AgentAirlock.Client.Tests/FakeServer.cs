using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace AgentAirlock.Client.Tests;

/// <summary>
/// A hand-scripted HTTP server on loopback TCP or a Unix socket, for the answers a real
/// <c>airlock serve</c> never gives. It records each request it read.
/// </summary>
internal sealed class FakeServer : IDisposable
{
    private readonly Socket _listener;
    private readonly Func<Stream, Task> _respond;
    private readonly string? _socketDir;
    private readonly CancellationTokenSource _stop = new();

    private FakeServer(Socket listener, string url, Func<Stream, Task> respond, string? socketDir)
    {
        _listener = listener;
        Url = url;
        _respond = respond;
        _socketDir = socketDir;
        _ = Task.Run(AcceptLoopAsync);
    }

    public string Url { get; }

    public ConcurrentQueue<string> Requests { get; } = new();

    public static FakeServer Tcp(Func<Stream, Task> respond)
    {
        var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(16);
        int port = ((IPEndPoint)listener.LocalEndPoint!).Port;
        return new FakeServer(listener, $"http://127.0.0.1:{port}", respond, null);
    }

    public static FakeServer Unix(Func<Stream, Task> respond)
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("alk-fake-");
        string path = Path.Combine(dir.FullName, "s.sock");
        var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(path));
        listener.Listen(16);
        return new FakeServer(listener, "unix:" + path, respond, dir.FullName);
    }

    public static Func<Stream, Task> Answer(int status, string body) => async stream =>
    {
        byte[] bytes = Encoding.UTF8.GetBytes(body);
        byte[] head = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {bytes.Length}\r\nConnection: close\r\n\r\n");
        await stream.WriteAsync(head);
        await stream.WriteAsync(bytes);
    };

    private async Task AcceptLoopAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            Socket connection;
            try
            {
                connection = await _listener.AcceptAsync(_stop.Token);
            }
            catch (Exception)
            {
                return;
            }
            _ = Task.Run(async () =>
            {
                using (connection)
                using (var stream = new NetworkStream(connection, ownsSocket: false))
                {
                    try
                    {
                        await ServeAsync(stream);
                        connection.Shutdown(SocketShutdown.Both);
                    }
                    catch (Exception)
                    {
                        // the client hung up
                    }
                }
            });
        }
    }

    private async Task ServeAsync(NetworkStream stream)
    {
        var head = new MemoryStream();
        int matched = 0;
        byte[] one = new byte[1];
        while (matched < 4)
        {
            if (await stream.ReadAsync(one) == 0)
            {
                return;
            }
            head.WriteByte(one[0]);
            matched = one[0] == (matched % 2 == 0 ? (byte)'\r' : (byte)'\n') ? matched + 1 : (one[0] == '\r' ? 1 : 0);
        }
        string headers = Encoding.Latin1.GetString(head.ToArray());
        int length = 0;
        foreach (string line in headers.Split("\r\n"))
        {
            if (line.StartsWith("content-length:", StringComparison.OrdinalIgnoreCase))
            {
                length = int.Parse(line.Substring(15).Trim(), System.Globalization.CultureInfo.InvariantCulture);
            }
        }
        byte[] body = new byte[length];
        await stream.ReadExactlyAsync(body);
        Requests.Enqueue(headers + Encoding.UTF8.GetString(body));
        await _respond(stream);
        await stream.FlushAsync();
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Dispose();
        _stop.Dispose();
        if (_socketDir is not null)
        {
            try
            {
                Directory.Delete(_socketDir, recursive: true);
            }
            catch (IOException)
            {
                // cleaned later
            }
        }
    }
}
