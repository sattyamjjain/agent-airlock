using System;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Xunit;

namespace AgentAirlock.Client.Tests;

/// <summary>The client against a real <c>airlock serve</c> started from the checkout.</summary>
public class LiveServerTests
{
    private const string Policy = "{\"schema_version\":1,\"allowed_tools\":[\"lookup\"],\"default_deny\":true}";

    private static JsonObject Schema() => new()
    {
        ["type"] = "object",
        ["properties"] = new JsonObject { ["city"] = new JsonObject { ["type"] = "string" } },
        ["required"] = new JsonArray("city"),
        ["additionalProperties"] = false,
    };

    [Fact]
    public async Task OverTcpTheTokenIsSentAndAWrongOneIsADeny()
    {
        using LiveServer server = await LiveServer.StartAsync(Policy, tcp: true);
        var request = new CheckRequest(new CheckTool("lookup", Schema()), new JsonObject { ["city"] = "Pune" })
        {
            RequestId = "q1",
        };
        using (var good = new AirlockClient(new AirlockClientOptions { Url = server.Url, Token = LiveServer.Token }))
        {
            Verdict verdict = await good.CheckAsync(request);
            Assert.True(verdict.Decision == Decision.Allow, verdict.Reason);
            Assert.Equal("q1", verdict.RequestId);
            Assert.NotEmpty(verdict.InputDigest);

            Verdict denied = await good.CheckAsync(new CheckRequest(new CheckTool("wipe", Schema()), new JsonObject { ["city"] = "Pune" }));
            Assert.Equal(Decision.Deny, denied.Decision);
            Assert.StartsWith("AIRLOCK_BLOCK", denied.Reason, StringComparison.Ordinal);
            Assert.NotEqual("client_error", denied.RuleId); // the server decided, not the client
        }
        using (var bad = new AirlockClient(new AirlockClientOptions { Url = server.Url, Token = new string('x', 40) }))
        {
            Verdict verdict = await bad.CheckAsync(request);
            Assert.Equal(Decision.Deny, verdict.Decision);
            Assert.False(verdict.Retryable); // a refused token fails the same way every time
            Assert.Contains("HTTP 401", verdict.Reason, StringComparison.Ordinal);
        }
        using (var none = new AirlockClient(new AirlockClientOptions { Url = server.Url, TokenFile = null }))
        {
            Assert.Equal(Decision.Deny, (await none.CheckAsync(request)).Decision);
        }
    }

    [Fact]
    public async Task OverAUnixSocketAGhostArgumentComesBackStripped()
    {
        using LiveServer server = await LiveServer.StartAsync(Policy, tcp: false);
        using AirlockClient client = server.Client();
        Verdict verdict = await client.CheckAsync(new CheckRequest(
            new CheckTool("lookup", Schema()),
            new JsonObject { ["city"] = "Pune", ["force"] = true }));
        Assert.True(verdict.Decision == Decision.Allow, verdict.Reason);
        Assert.True(JsonNode.DeepEquals(new JsonObject { ["city"] = "Pune" }, verdict.UpdatedArguments), verdict.UpdatedArguments?.ToJsonString());
    }
}
