using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace AgentAirlock.Client.Tests;

/// <summary>The client's fail-closed paths, against scripted servers and no server at all.</summary>
public class ClientTests
{
    private static CheckRequest Request(JsonObject? arguments = null) => new(
        new CheckTool("lookup", new JsonObject
        {
            ["type"] = "object",
            ["properties"] = new JsonObject { ["city"] = new JsonObject { ["type"] = "string" } },
        }),
        arguments ?? new JsonObject { ["city"] = "Pune" });

    private const string Allow =
        "{\"decision\":\"allow\",\"input_digest\":\"d\",\"request_id\":\"r\",\"schema\":\"airlock.verdict/v1\"}";

    private static AirlockClient Client(string url, string? token = null) =>
        new(new AirlockClientOptions { Url = url, Token = token, Timeout = TimeSpan.FromMilliseconds(500) });

    private static void AssertRefused(Verdict verdict, bool retryable)
    {
        Assert.Equal(Decision.Deny, verdict.Decision);
        Assert.Equal("client_error", verdict.RuleId);
        Assert.Equal("policy_indeterminate", verdict.BlockReason);
        Assert.StartsWith("AIRLOCK_BLOCK: ", verdict.Reason, StringComparison.Ordinal);
        Assert.EndsWith(", so the call is refused", verdict.Reason, StringComparison.Ordinal);
        Assert.Equal(retryable, verdict.Retryable);
        Assert.False(verdict.IsAllowed);
    }

    [Fact]
    public async Task AnUnreachableSocketIsADenyNotAnException()
    {
        using var client = Client("unix:/nonexistent/airlock.sock");
        Verdict verdict = await client.CheckAsync(Request());
        AssertRefused(verdict, retryable: true);
        Assert.Equal("client", verdict.RequestId);
    }

    [Fact]
    public async Task AClosedTcpPortIsADeny()
    {
        int port;
        using (var probe = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            probe.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            port = ((IPEndPoint)probe.LocalEndPoint!).Port;
        }
        using var client = Client($"http://127.0.0.1:{port}");
        Verdict verdict = await client.CheckAsync(Request() with { RequestId = "r9" });
        AssertRefused(verdict, retryable: true);
        Assert.Equal("r9", verdict.RequestId);
    }

    [Theory]
    [InlineData("ftp://example.com")]
    [InlineData("unix:")]
    [InlineData("not a url")]
    [InlineData("file:///etc/passwd")]
    public async Task AUrlThatIsNotHttpHttpsOrUnixIsADeny(string url)
    {
        using var client = Client(url);
        AssertRefused(await client.CheckAsync(Request()), retryable: false);
    }

    [Fact]
    public async Task ATokenFileThatCannotBeReadIsADeny()
    {
        using var client = new AirlockClient(new AirlockClientOptions
        {
            Url = "http://127.0.0.1:9",
            TokenFile = "/nonexistent/token",
        });
        Verdict verdict = await client.CheckAsync(Request());
        AssertRefused(verdict, retryable: false);
        Assert.Contains("token file", verdict.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ARequestJsonCannotCarryIsRefusedAndNeverSent()
    {
        using var server = FakeServer.Tcp(FakeServer.Answer(200, Allow));
        using var client = Client(server.Url);
        AssertRefused(await client.CheckAsync(Request(new JsonObject { ["n"] = double.NaN })), retryable: false);
        AssertRefused(await client.CheckAsync(Request(new JsonObject { ["n"] = float.PositiveInfinity })), retryable: false);
        AssertRefused(await client.CheckAsync(Request(new JsonObject { ["s"] = "lone \ud800" })), retryable: false);
        AssertRefused(await client.CheckAsync(Request(new JsonObject { ["\udc00"] = "key" })), retryable: false);
        AssertRefused(await client.CheckAsync(null!), retryable: false);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task ATokenAHeaderCannotCarryIsRefusedAndNeverSent()
    {
        using var server = FakeServer.Tcp(FakeServer.Answer(200, Allow));
        using var client = Client(server.Url, token: "abc\r\nX-Evil: 1");
        AssertRefused(await client.CheckAsync(Request()), retryable: false);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task TheTokenFromTheFileIsSentOverTcp()
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("alk-token-");
        string file = Path.Combine(dir.FullName, "token");
        await File.WriteAllTextAsync(file, "# serve tokens\n\n  " + new string('k', 40) + " ops-agent # the principal\n");
        try
        {
            using var server = FakeServer.Tcp(FakeServer.Answer(200, Allow));
            using var client = new AirlockClient(new AirlockClientOptions { Url = server.Url, TokenFile = file });
            Verdict verdict = await client.CheckAsync(Request());
            Assert.Equal(Decision.Allow, verdict.Decision);
            string sent = Assert.Single(server.Requests);
            Assert.StartsWith("POST /v1/check HTTP/1.1\r\n", sent, StringComparison.Ordinal);
            Assert.Contains("Authorization: Bearer " + new string('k', 40) + "\r\n", sent, StringComparison.Ordinal);
            Assert.Contains("content-type: application/json", sent, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("transfer-encoding", sent, StringComparison.OrdinalIgnoreCase);
            Assert.EndsWith(Request().ToJson(), sent, StringComparison.Ordinal);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task OverAUnixSocketTheRequestIsWellFormedHttp()
    {
        using var server = FakeServer.Unix(FakeServer.Answer(200, Allow));
        using var client = Client(server.Url, token: new string('s', 40));
        Verdict verdict = await client.CheckAsync(Request());
        Assert.Equal(Decision.Allow, verdict.Decision);
        string sent = Assert.Single(server.Requests);
        Assert.StartsWith("POST /v1/check HTTP/1.1\r\n", sent, StringComparison.Ordinal);
        Assert.Contains("Host: localhost\r\n", sent, StringComparison.Ordinal);
        Assert.Contains("Content-Length: " + Request().ToUtf8Json().Length, sent, StringComparison.Ordinal);
        Assert.Contains("Authorization: Bearer " + new string('s', 40), sent, StringComparison.Ordinal);
        Assert.EndsWith(Request().ToJson(), sent, StringComparison.Ordinal);
    }

    private static readonly Func<Stream, Task> Trickle = async stream =>
    {
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n\r\n"));
        for (int i = 0; i < 100; i++)
        {
            await stream.WriteAsync(" "u8.ToArray());
            await stream.FlushAsync();
            await Task.Delay(100);
        }
    };

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AServerThatTricklesBytesIsRefusedAtTheDeadline(bool tcp)
    {
        using var server = tcp ? FakeServer.Tcp(Trickle) : FakeServer.Unix(Trickle);
        using var client = Client(server.Url);
        var watch = Stopwatch.StartNew();
        Verdict verdict = await client.CheckAsync(Request());
        AssertRefused(verdict, retryable: true);
        Assert.True(watch.ElapsedMilliseconds < 3000, $"the deadline held: {watch.ElapsedMilliseconds} ms");
    }

    [Fact]
    public async Task ACancelledCheckIsADenyNotAnException()
    {
        using var server = FakeServer.Unix(Trickle);
        using var client = new AirlockClient(new AirlockClientOptions { Url = server.Url });
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        Verdict verdict = await client.CheckAsync(Request(), cancel.Token);
        AssertRefused(verdict, retryable: true);
        Assert.Contains("cancelled", verdict.Reason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true, "{\"decision\":\"allow\",\"request_id\":\"r\",\"input_digest\":\"\",\"updated_arguments\":\"x\"}")]
    [InlineData(false, "{\"decision\":\"allow\",\"request_id\":\"r\"}")]
    [InlineData(true, "{\"decision\":\"yes\",\"request_id\":\"r\",\"input_digest\":\"\"}")]
    [InlineData(false, "{\"decision\":\"allow\",\"request_id\":\"r\",\"input_digest\":\"\",\"schema\":\"airlock.verdict/v9\"}")]
    [InlineData(true, "[\"allow\"]")]
    [InlineData(false, "{\"decision\":\"allow\",\"request_id\":\"r\",\"input_digest\":\"\",\"fix_hints\":[1]}")]
    public async Task AnAnswerThatIsNotAVerdictIsADeny(bool tcp, string answer)
    {
        using var server = tcp ? FakeServer.Tcp(FakeServer.Answer(200, answer)) : FakeServer.Unix(FakeServer.Answer(200, answer));
        using var client = Client(server.Url);
        Verdict verdict = await client.CheckAsync(Request());
        AssertRefused(verdict, retryable: false);
        Assert.Contains("not a verdict", verdict.Reason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"decision\":\"deny\",\"decision\":\"allow\",\"request_id\":\"r\",\"input_digest\":\"\"}")]
    [InlineData("{\"decision\":\"allow\",\"input_digest\":\"d\",\"request_id\":\"r\"} trailing")]
    [InlineData("{\"decision\":\"allow\",\"input_digest\":\"d\",\"request_id\":\"r\",}")]
    [InlineData("{\"decision\":\"allow\" /* a comment */,\"input_digest\":\"d\",\"request_id\":\"r\"}")]
    [InlineData("{\"decision\":\"allow\",\"input_digest\":\"d\",\"request_id\":\"\\ud800\"}")]
    [InlineData("{\"decision\":\"allow\",\"input_digest\":\"d\",\"request_id\":\"r\",\"updated_arguments\":{\"n\":1e400}}")]
    public async Task AnAnswerThatIsNotStrictJsonIsADeny(string answer)
    {
        using var server = FakeServer.Tcp(FakeServer.Answer(200, answer));
        using var client = Client(server.Url);
        Verdict verdict = await client.CheckAsync(Request());
        AssertRefused(verdict, retryable: false);
        Assert.Contains("not JSON", verdict.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ANon200StatusIsADenyAndSaysWhetherToRetry()
    {
        using (var server = FakeServer.Unix(FakeServer.Answer(503, "{\"error\":\"too many decisions in flight\"}")))
        using (var client = Client(server.Url))
        {
            Verdict verdict = await client.CheckAsync(Request());
            AssertRefused(verdict, retryable: true);
            Assert.Contains("HTTP 503: too many decisions in flight", verdict.Reason, StringComparison.Ordinal);
        }
        using (var server = FakeServer.Tcp(FakeServer.Answer(401, "{\"error\":\"a valid bearer token is required\"}")))
        using (var client = Client(server.Url))
        {
            Verdict verdict = await client.CheckAsync(Request());
            AssertRefused(verdict, retryable: false);
            Assert.Contains("HTTP 401", verdict.Reason, StringComparison.Ordinal);
        }
        using (var server = FakeServer.Tcp(FakeServer.Answer(201, Allow)))
        using (var client = Client(server.Url))
        {
            AssertRefused(await client.CheckAsync(Request()), retryable: false);
        }
    }

    [Fact]
    public async Task ARedirectIsNotFollowed()
    {
        using var elsewhere = FakeServer.Tcp(FakeServer.Answer(200, Allow));
        using var server = FakeServer.Tcp(async stream => await stream.WriteAsync(Encoding.ASCII.GetBytes(
            $"HTTP/1.1 307 Temporary Redirect\r\nLocation: {elsewhere.Url}/v1/check\r\nContent-Length: 0\r\n\r\n")));
        using var client = Client(server.Url);
        Verdict verdict = await client.CheckAsync(Request());
        AssertRefused(verdict, retryable: false);
        Assert.Contains("HTTP 307", verdict.Reason, StringComparison.Ordinal);
        Assert.Empty(elsewhere.Requests);
    }

    [Fact]
    public async Task TheDefaultProxyIsNotUsed()
    {
        using var proxy = FakeServer.Tcp(FakeServer.Answer(200, Allow));
        using var server = FakeServer.Tcp(FakeServer.Answer(200, Allow));
        IWebProxy previous = System.Net.Http.HttpClient.DefaultProxy;
        try
        {
            System.Net.Http.HttpClient.DefaultProxy = new WebProxy(new Uri(proxy.Url), false); // false: do not bypass loopback
            using var client = Client(server.Url);
            Assert.Equal(Decision.Allow, (await client.CheckAsync(Request())).Decision);
            Assert.Single(server.Requests);
            Assert.Empty(proxy.Requests);
        }
        finally
        {
            System.Net.Http.HttpClient.DefaultProxy = previous;
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnAnswerOverTheSizeLimitIsADeny(bool tcp)
    {
        string huge = "{\"pad\":\"" + new string('x', AirlockClient.MaxAnswerBytes) + "\"}";
        using var server = tcp ? FakeServer.Tcp(FakeServer.Answer(200, huge)) : FakeServer.Unix(FakeServer.Answer(200, huge));
        using var client = Client(server.Url);
        Verdict verdict = await client.CheckAsync(Request());
        AssertRefused(verdict, retryable: false);
        Assert.Contains("too large", verdict.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnAnswerCutShortIsARetryableDeny()
    {
        using var server = FakeServer.Unix(async stream => await stream.WriteAsync(Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{\"decision\"")));
        using var client = Client(server.Url);
        AssertRefused(await client.CheckAsync(Request()), retryable: true);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AVerdictForAnotherRequestIsADeny(bool tcp)
    {
        using var server = tcp ? FakeServer.Tcp(FakeServer.Answer(200, Allow)) : FakeServer.Unix(FakeServer.Answer(200, Allow));
        using var client = Client(server.Url);
        Verdict verdict = await client.CheckAsync(Request() with { RequestId = "mine" });
        AssertRefused(verdict, retryable: false);
        Assert.Equal("mine", verdict.RequestId);
        Assert.Contains("answered for another request", verdict.Reason, StringComparison.Ordinal);
        // A request that names no id (null or empty) takes the verdict's own.
        Assert.Equal(Decision.Allow, (await client.CheckAsync(Request())).Decision);
        Assert.Equal(Decision.Allow, (await client.CheckAsync(Request() with { RequestId = "" })).Decision);
        Assert.Equal(Decision.Allow, (await client.CheckAsync(Request() with { RequestId = "r" })).Decision);
    }

    [Fact]
    public async Task AnAllowIsReadWithEveryField()
    {
        const string answer = "{\"block_reason\":null,\"decision\":\"allow\",\"fix_hints\":[],\"input_digest\":\"9b\","
            + "\"policy_digest\":\"4e\",\"policy_layer\":null,\"reason\":null,\"request_id\":\"r1\","
            + "\"retryable\":null,\"rule_id\":null,\"schema\":\"airlock.verdict/v1\",\"shadow_refusals\":[],"
            + "\"updated_arguments\":{\"city\":\"Pune\"},\"a_later_field\":1}";
        using var server = FakeServer.Unix(FakeServer.Answer(200, answer));
        using var client = Client(server.Url);
        Verdict verdict = await client.CheckAsync(Request() with { RequestId = "r1" });
        Assert.True(verdict.IsAllowed);
        Assert.Equal("Pune", (string?)verdict.UpdatedArguments!["city"]);
        Assert.Equal("9b", verdict.InputDigest);
        Assert.Equal("4e", verdict.PolicyDigest);
        Assert.Empty(verdict.FixHints);
    }

    [Fact]
    public void AStrictReaderRefusesARepeatedKeyInsideTheArguments()
    {
        Assert.Throws<JsonException>(() => CheckRequest.FromJson(
            "{\"schema\":\"airlock.check/v1\",\"tool\":{\"name\":\"x\"},\"arguments\":{\"a\":1,\"a\":2}}"));
        string deep = new string('[', 300) + new string(']', 300);
        Assert.ThrowsAny<JsonException>(() => Verdict.FromJson(deep));
    }
}
