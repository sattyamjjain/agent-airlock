using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Xunit;

namespace AgentAirlock.Client.Tests;

/// <summary>
/// Conformance: every shared door vector (<c>conformance/door_vectors/v1</c>) through a real
/// <c>airlock serve</c>, over a Unix socket and over TCP with a token, read back through this
/// client. Each request is read with <see cref="CheckRequest.FromJson"/>, which refuses a key
/// the model lacks, so a field added to the wire format fails here.
/// </summary>
public class DoorVectorTests
{
    private static string Vectors => Path.Combine(Repo.Root, "conformance", "door_vectors", "v1");

    private static IEnumerable<string> Files() =>
        Directory.GetFiles(Vectors, "*.json")
            .Where(f => Path.GetFileName(f) != "index.json")
            .OrderBy(f => f, StringComparer.Ordinal);

    public static IEnumerable<object[]> Configurations()
    {
        foreach (string file in Files())
        {
            JsonObject document = JsonNode.Parse(File.ReadAllText(file))!.AsObject();
            foreach (JsonNode? configuration in document["configurations"]!.AsArray())
            {
                foreach (bool tcp in new[] { false, true })
                {
                    yield return new object[] { Path.GetFileName(file), (string)configuration!["id"]!, tcp };
                }
            }
        }
    }

    [Fact]
    public void TheVectorsAreThere() => Assert.True(Files().Count() >= 10);

    [Theory]
    [MemberData(nameof(Configurations))]
    public async Task EveryVectorGetsItsVerdict(string file, string configurationId, bool tcp)
    {
        JsonObject document = JsonNode.Parse(File.ReadAllText(Path.Combine(Vectors, file)))!.AsObject();
        JsonObject configuration = document["configurations"]!.AsArray()
            .Select(c => c!.AsObject())
            .Single(c => (string?)c["id"] == configurationId);
        var failures = new List<string>();
        int checkedCount = 0;
        using (LiveServer server = await LiveServer.StartAsync(configuration["policy"]!.ToJsonString(), tcp))
        using (AirlockClient client = server.Client())
        {
            foreach (JsonNode? raw in configuration["vectors"]!.AsArray())
            {
                JsonObject vector = raw!.AsObject();
                CheckRequest request = CheckRequest.FromJson(vector["request"]!.ToJsonString());
                Verdict verdict = await client.CheckAsync(request);
                JsonObject got = JsonNode.Parse(verdict.ToJson())!.AsObject();
                foreach (KeyValuePair<string, JsonNode?> expected in vector["expect"]!.AsObject())
                {
                    JsonNode? actual = got[expected.Key];
                    if (!JsonNode.DeepEquals(actual, expected.Value))
                    {
                        failures.Add($"{vector["id"]}: {expected.Key} {actual?.ToJsonString() ?? "null"} != "
                            + $"{expected.Value?.ToJsonString() ?? "null"} ({verdict.Reason})");
                    }
                }
                checkedCount++;
            }
        }
        Assert.True(checkedCount > 0, "the configuration holds no vector");
        Assert.Empty(failures);
    }
}
