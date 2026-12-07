using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Xunit;

namespace AgentAirlock.Client.Tests;

/// <summary>
/// The client's models against the wire schemas the Python package ships
/// (<c>src/agent_airlock/schemas/door/v1</c>): a property added, removed or retyped there
/// fails here until the client follows.
/// </summary>
public class SchemaDriftTests
{
    private static JsonObject Schema(string name) =>
        JsonNode.Parse(File.ReadAllText(Path.Combine(
            Repo.Root, "src", "agent_airlock", "schemas", "door", "v1", name + ".schema.json")))!.AsObject();

    private static JsonObject Properties(JsonObject schema) => schema["properties"]!.AsObject();

    private static JsonObject Definition(JsonObject schema, string name) => schema["$defs"]![name]!.AsObject();

    private static SortedSet<string> SchemaKeys(JsonObject properties) =>
        new(properties.Select(p => p.Key), StringComparer.Ordinal);

    /// <summary>The wire names the serializer uses: each property's <c>[JsonPropertyName]</c>.</summary>
    private static SortedSet<string> WireNames(Type type) =>
        new(type.GetProperties(BindingFlags.Public | BindingFlags.Instance)
                .Where(p => p.GetCustomAttribute<JsonIgnoreAttribute>() is null && p.Name != "EqualityContract")
                .Select(p => p.GetCustomAttribute<JsonPropertyNameAttribute>()?.Name ?? "<" + p.Name + " has no wire name>"),
            StringComparer.Ordinal);

    [Fact]
    public void EveryModelHasExactlyTheSchemasProperties()
    {
        JsonObject check = Schema("check");
        Assert.Equal(SchemaKeys(Properties(check)), WireNames(typeof(CheckRequest)));
        Assert.Equal(SchemaKeys(Properties(Definition(check, "CheckTool"))), WireNames(typeof(CheckTool)));
        Assert.Equal(SchemaKeys(Properties(Definition(check, "CheckContext"))), WireNames(typeof(CheckContext)));
        Assert.Equal(SchemaKeys(Properties(Schema("verdict"))), WireNames(typeof(Verdict)));
    }

    [Fact]
    public void TheConstantsAndTheDecisionEnumMatch()
    {
        Assert.Equal(CheckRequest.SchemaId, (string?)Properties(Schema("check"))["schema"]!["const"]);
        JsonObject verdict = Properties(Schema("verdict"));
        Assert.Equal(Verdict.SchemaId, (string?)verdict["schema"]!["const"]);
        var wire = verdict["decision"]!["enum"]!.AsArray().Select(v => (string?)v).ToArray();
        Assert.Equal(wire, Enum.GetNames<Decision>().Select(n => n.ToLowerInvariant()).ToArray());
        foreach (Decision decision in Enum.GetValues<Decision>())
        {
            string json = (Verdict.Refusal("x") with { Decision = decision }).ToJson();
            Assert.Equal(decision, Verdict.FromJson(json).Decision);
        }
    }

    [Fact]
    public void AFullRequestIsWrittenWithEverySchemaProperty()
    {
        var request = new CheckRequest(
            new CheckTool("lookup", new JsonObject { ["type"] = "object" }),
            new JsonObject { ["city"] = "Pune" })
        {
            RequestId = "r1",
            Host = "claude-code",
            Context = new CheckContext
            {
                Metadata = new JsonObject { ["transport"] = "stdio" },
                SessionId = "s1",
                ToolCallId = "c1",
            },
        };
        JsonObject written = JsonNode.Parse(request.ToJson())!.AsObject();
        JsonObject check = Schema("check");
        Assert.Equal(SchemaKeys(Properties(check)), SchemaKeys(written));
        Assert.Equal(SchemaKeys(Properties(Definition(check, "CheckTool"))), SchemaKeys(written["tool"]!.AsObject()));
        Assert.Equal(SchemaKeys(Properties(Definition(check, "CheckContext"))), SchemaKeys(written["context"]!.AsObject()));
        Assert.Equal(request.ToJson(), CheckRequest.FromJson(request.ToJson()).ToJson());
    }

    private static JsonObject FullVerdict() => new()
    {
        ["schema"] = "airlock.verdict/v1",
        ["request_id"] = "r1",
        ["decision"] = "deny",
        ["reason"] = "AIRLOCK_BLOCK: no",
        ["fix_hints"] = new JsonArray("ask for less"),
        ["block_reason"] = "path_violation",
        ["rule_id"] = "rule",
        ["policy_layer"] = "filesystem",
        ["retryable"] = false,
        ["updated_arguments"] = new JsonObject { ["path"] = "/tmp/x" },
        ["shadow_refusals"] = new JsonArray(new JsonObject { ["layer"] = "2.75" }),
        ["policy_digest"] = "pd",
        ["input_digest"] = "id",
    };

    [Fact]
    public void EveryVerdictPropertyIsRead()
    {
        JsonObject full = FullVerdict();
        Assert.Equal(SchemaKeys(Properties(Schema("verdict"))), SchemaKeys(full));
        Verdict verdict = Verdict.FromJson(full.ToJsonString());
        JsonObject back = JsonNode.Parse(verdict.ToJson())!.AsObject();
        Assert.True(JsonNode.DeepEquals(full, back), back.ToJsonString());
    }

    [Fact]
    public void AVerdictMissingARequiredPropertyIsRefused()
    {
        var required = Schema("verdict")["required"]!.AsArray().Select(v => (string)v!).ToArray();
        Assert.Equal(new[] { "decision", "input_digest", "request_id" }, required.OrderBy(r => r, StringComparer.Ordinal));
        foreach (string name in required)
        {
            JsonObject verdict = FullVerdict();
            verdict.Remove(name);
            Assert.Throws<JsonException>(() => Verdict.FromJson(verdict.ToJsonString()));
        }
    }

    private static HashSet<string> Types(JsonObject node)
    {
        var found = new HashSet<string>(StringComparer.Ordinal);
        if (node["type"] is JsonValue type)
        {
            found.Add((string)type!);
        }
        if (node["anyOf"] is JsonArray options)
        {
            foreach (JsonNode? option in options)
            {
                found.UnionWith(Types(option!.AsObject()));
            }
        }
        return found;
    }

    /// <summary>A value of a type the node does not admit, or one outside its enum or const.</summary>
    private static JsonNode WrongValue(JsonObject node)
    {
        if (node.ContainsKey("const"))
        {
            return JsonValue.Create("airlock.verdict/v0");
        }
        if (node.ContainsKey("enum"))
        {
            return JsonValue.Create("maybe");
        }
        HashSet<string> admitted = Types(node);
        Assert.NotEmpty(admitted);
        return admitted.Contains("string") ? JsonValue.Create(42) : JsonValue.Create("x");
    }

    [Fact]
    public void AVerdictPropertyOfTheWrongTypeIsRefused()
    {
        var accepted = new List<string>();
        foreach (KeyValuePair<string, JsonNode?> property in Properties(Schema("verdict")))
        {
            JsonObject node = property.Value!.AsObject();
            JsonObject verdict = FullVerdict();
            verdict[property.Key] = WrongValue(node);
            if (Reads(verdict))
            {
                accepted.Add(property.Key);
            }
            if (node["items"] is JsonObject items)
            {
                verdict[property.Key] = new JsonArray(WrongValue(items));
                if (Reads(verdict))
                {
                    accepted.Add(property.Key + "[]");
                }
            }
        }
        Assert.Empty(accepted);
    }

    private static bool Reads(JsonObject verdict)
    {
        try
        {
            Verdict.FromJson(verdict.ToJsonString());
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    [Fact]
    public void ARequestWithAKeyTheModelLacksIsRefused()
    {
        Assert.Throws<JsonException>(() => CheckRequest.FromJson(
            "{\"schema\":\"airlock.check/v1\",\"tool\":{\"name\":\"x\"},\"agent_id\":\"root\"}"));
        Assert.Throws<JsonException>(() => CheckRequest.FromJson(
            "{\"schema\":\"airlock.check/v1\",\"tool\":{\"name\":\"x\",\"owner\":\"me\"}}"));
        Assert.Throws<JsonException>(() => CheckRequest.FromJson(
            "{\"schema\":\"airlock.check/v2\",\"tool\":{\"name\":\"x\"}}"));
        Assert.Throws<JsonException>(() => CheckRequest.FromJson(
            "{\"schema\":\"airlock.check/v1\",\"tool\":{\"name\":\"x\"},\"arguments\":null}"));
    }
}
