using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace AgentAirlock.Client;

/// <summary>Settings for an <see cref="AirlockClient"/>.</summary>
public sealed class AirlockClientOptions
{
    /// <summary>
    /// <c>http://host:port</c>, <c>https://...</c> or <c>unix:/path/to/socket</c>. Default
    /// <c>$AIRLOCK_SERVE_URL</c>, else <see cref="AirlockClient.DefaultUrl"/>. A URL that is none
    /// of these makes every check a deny.
    /// </summary>
    public string? Url { get; set; }

    /// <summary>The bearer token. Default: read from <see cref="TokenFile"/>. Optional on a Unix socket.</summary>
    public string? Token { get; set; }

    /// <summary>
    /// A file whose first token is used, read on each check (a rotated token is picked up).
    /// Default <c>$AIRLOCK_SERVE_TOKEN_FILE</c>.
    /// </summary>
    public string? TokenFile { get; set; }

    /// <summary>The deadline for one whole check (not an idle timeout). Default 5 seconds.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(5);
}

/// <summary>
/// A client for <c>airlock serve</c>: ask whether a tool call may run, get Airlock's verdict.
/// <para>
/// It fails closed: whatever goes wrong (no server, a refused token, a non-200 status, a
/// timeout, an answer that is not a verdict, a token file that cannot be read, a request that
/// cannot be written as JSON, a cancelled check) comes back from <see cref="CheckAsync"/> as a
/// <c>deny</c> verdict, never as an exception and never as an allow. TCP and Unix sockets both
/// go through <see cref="HttpClient"/> over HTTP/1.1; a Unix socket through a
/// <see cref="SocketsHttpHandler.ConnectCallback"/> that connects a
/// <see cref="UnixDomainSocketEndPoint"/>
/// (https://learn.microsoft.com/en-us/dotnet/api/system.net.http.socketshttphandler.connectcallback).
/// </para>
/// Thread-safe; dispose it to release its connections.
/// </summary>
public sealed class AirlockClient : IDisposable
{
    /// <summary>The URL used when neither the options nor <c>AIRLOCK_SERVE_URL</c> names one.</summary>
    public const string DefaultUrl = "http://127.0.0.1:8765";

    /// <summary>The longest answer read: a verdict is small.</summary>
    internal const int MaxAnswerBytes = 1_048_576;

    private static readonly Regex TokenShape = new("^[\\x21-\\x7e]+$", RegexOptions.CultureInvariant);

    private readonly string? _token;
    private readonly string? _tokenFile;
    private readonly HttpClient? _http;
    private readonly Uri? _target;
    private readonly string? _configurationProblem;

    /// <summary>Creates a client; <paramref name="options"/> null means every default.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The timeout is not positive.</exception>
    public AirlockClient(AirlockClientOptions? options = null)
    {
        options ??= new AirlockClientOptions();
        if (options.Timeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "the timeout must be positive");
        }
        Url = options.Url ?? NonEmpty(Environment.GetEnvironmentVariable("AIRLOCK_SERVE_URL")) ?? DefaultUrl;
        Timeout = options.Timeout;
        _token = options.Token;
        _tokenFile = options.TokenFile ?? NonEmpty(Environment.GetEnvironmentVariable("AIRLOCK_SERVE_TOKEN_FILE"));

        var handler = new SocketsHttpHandler
        {
            UseProxy = false, // a proxy could route a loopback check elsewhere
            AllowAutoRedirect = false,
            UseCookies = false,
            ConnectTimeout = options.Timeout,
        };
        if (Url.StartsWith("unix:", StringComparison.Ordinal))
        {
            string socketPath = Url.Substring("unix:".Length);
            if (socketPath.Length == 0)
            {
                _configurationProblem = $"the serve URL {Url} names no socket path";
                handler.Dispose();
                return;
            }
            handler.ConnectCallback = (_, cancel) => ConnectUnixAsync(socketPath, cancel);
            _target = new Uri("http://localhost/v1/check");
        }
        else if (Uri.TryCreate(Url, UriKind.Absolute, out Uri? baseUri)
                 && (baseUri.Scheme == Uri.UriSchemeHttp || baseUri.Scheme == Uri.UriSchemeHttps)
                 && baseUri.Host.Length > 0)
        {
            _target = new Uri(baseUri, "/v1/check");
        }
        else
        {
            _configurationProblem = $"the serve URL {Url} is not http, https or unix:";
            handler.Dispose();
            return;
        }
        _http = new HttpClient(handler) { Timeout = System.Threading.Timeout.InfiniteTimeSpan };
    }

    /// <summary>Where the client sends checks.</summary>
    public string Url { get; }

    /// <summary>The deadline for one whole check.</summary>
    public TimeSpan Timeout { get; }

    /// <summary>
    /// Decides one call. Never throws: a failure is a <c>deny</c> verdict whose
    /// <see cref="Verdict.RuleId"/> is <c>client_error</c> and whose
    /// <see cref="Verdict.Retryable"/> says whether asking again may help. When the request
    /// names a <see cref="CheckRequest.RequestId"/>, a verdict for any other id is refused too.
    /// </summary>
    public async Task<Verdict> CheckAsync(CheckRequest request, CancellationToken cancellationToken = default)
    {
        string? id = request?.RequestId;
        try
        {
            if (request is null)
            {
                throw new CheckFailedException("there is no request", retryable: false);
            }
            if (_configurationProblem is not null || _http is null || _target is null)
            {
                throw new CheckFailedException(_configurationProblem ?? "the client is not configured", retryable: false);
            }
            byte[] body;
            try
            {
                body = request.ToUtf8Json();
            }
            catch (JsonException e)
            {
                throw new CheckFailedException($"the request cannot be sent as JSON ({e.Message})", retryable: false);
            }
            byte[] answer = await PostAsync(body, cancellationToken).ConfigureAwait(false);
            JsonDocument document;
            try
            {
                document = WireJson.Parse(answer);
            }
            catch (JsonException)
            {
                throw new CheckFailedException("the answer is not JSON", retryable: false);
            }
            Verdict verdict;
            using (document)
            {
                try
                {
                    verdict = Verdict.FromElement(document.RootElement);
                }
                catch (JsonException)
                {
                    return Verdict.Refusal("airlock serve answered something that is not a verdict", id, retryable: false);
                }
            }
            if (!string.IsNullOrEmpty(id) && !string.Equals(verdict.RequestId, id, StringComparison.Ordinal))
            {
                return Verdict.Refusal("airlock serve answered for another request", id, retryable: false);
            }
            return verdict;
        }
        catch (CheckFailedException e)
        {
            return Verdict.Refusal($"Airlock could not be asked ({e.Message})", id, e.Retryable);
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            return Verdict.Refusal($"Airlock could not be asked ({e.Message})", id, retryable: true);
        }
    }

    private async Task<byte[]> PostAsync(byte[] body, CancellationToken cancellationToken)
    {
        string? bearer = Bearer();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(Timeout);
        using var message = new HttpRequestMessage(HttpMethod.Post, _target)
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new ByteArrayContent(body),
        };
        message.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        if (bearer is not null)
        {
            message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        }
        try
        {
            using HttpResponseMessage response = await _http!
                .SendAsync(message, HttpCompletionOption.ResponseHeadersRead, deadline.Token)
                .ConfigureAwait(false);
            byte[] answer = await ReadLimitedAsync(response.Content, deadline.Token).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw ServerError((int)response.StatusCode, answer);
            }
            return answer;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw new CheckFailedException("the check was cancelled", retryable: true);
        }
        catch (OperationCanceledException)
        {
            throw new CheckFailedException($"no answer in {(long)Timeout.TotalMilliseconds} ms", retryable: true);
        }
        catch (HttpRequestException e)
        {
            throw new CheckFailedException(e.Message, retryable: true);
        }
    }

    private static async Task<byte[]> ReadLimitedAsync(HttpContent content, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength is long declared && declared > MaxAnswerBytes)
        {
            throw new CheckFailedException("the answer is too large", retryable: false);
        }
        Stream stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            using var collected = new MemoryStream();
            byte[] chunk = new byte[16_384];
            int read;
            while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
            {
                if (collected.Length + read > MaxAnswerBytes)
                {
                    throw new CheckFailedException("the answer is too large", retryable: false);
                }
                collected.Write(chunk, 0, read);
            }
            return collected.ToArray();
        }
    }

    private static CheckFailedException ServerError(int status, byte[] body)
    {
        string detail = "";
        try
        {
            using JsonDocument document = WireJson.Parse(body);
            if (document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("error", out JsonElement error)
                && error.ValueKind == JsonValueKind.String)
            {
                string text = error.GetString()!;
                detail = ": " + (text.Length > 300 ? text.Substring(0, 300) : text);
            }
        }
        catch (JsonException)
        {
            // no JSON error text to keep
        }
        bool retryable = status >= 500 || status == 429;
        return new CheckFailedException($"airlock serve answered HTTP {status}{detail}", retryable);
    }

    private string? Bearer()
    {
        string? found = _token;
        if (string.IsNullOrEmpty(found) && _tokenFile is not null)
        {
            try
            {
                found = ReadToken(_tokenFile);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                throw new CheckFailedException($"the token file cannot be read ({e.Message})", retryable: false);
            }
        }
        if (string.IsNullOrEmpty(found))
        {
            return null;
        }
        if (!TokenShape.IsMatch(found))
        {
            throw new CheckFailedException("the token holds characters a header cannot carry", retryable: false);
        }
        return found;
    }

    /// <summary>The first token in <paramref name="path"/>: one <c>TOKEN [PRINCIPAL]</c> per line, <c>#</c> comments.</summary>
    internal static string? ReadToken(string path)
    {
        foreach (string line in File.ReadAllLines(path, Encoding.UTF8))
        {
            int hash = line.IndexOf('#', StringComparison.Ordinal);
            string words = (hash >= 0 ? line.Substring(0, hash) : line).Trim();
            if (words.Length > 0)
            {
                return words.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)[0];
            }
        }
        return null;
    }

    private static async ValueTask<Stream> ConnectUnixAsync(string path, CancellationToken cancellationToken)
    {
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), cancellationToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static string? NonEmpty(string? value) => string.IsNullOrEmpty(value) ? null : value;

    /// <inheritdoc />
    public void Dispose() => _http?.Dispose();

    /// <summary>Why a check could not be made, and whether trying again may help.</summary>
    private sealed class CheckFailedException : Exception
    {
        public CheckFailedException(string message, bool retryable)
            : base(message)
        {
            Retryable = retryable;
        }

        public bool Retryable { get; }
    }
}
