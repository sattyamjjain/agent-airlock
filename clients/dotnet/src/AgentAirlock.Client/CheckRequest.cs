using System.Collections.Generic;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace AgentAirlock.Client;

/// <summary>The tool being called: <c>CheckTool</c> in <c>airlock.check/v1</c>.</summary>
/// <param name="Name">The tool's name.</param>
/// <param name="InputSchema">
/// The tool's input JSON Schema; null means it takes no arguments, so any argument is a ghost
/// argument. Properties may carry <c>x-airlock-role</c> or <c>x-airlock</c>.
/// </param>
public sealed record CheckTool(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("input_schema")] JsonObject? InputSchema = null)
{
    private static readonly HashSet<string> Keys = new() { "name", "input_schema" };

    internal static CheckTool FromElement(JsonElement element)
    {
        WireJson.RequireObject(element, "tool");
        WireJson.OnlyKeys(element, Keys, "tool");
        return new CheckTool(
            WireJson.String(WireJson.Require(element, "name", "tool"), "tool.name"),
            element.TryGetProperty("input_schema", out JsonElement schema)
                ? WireJson.ObjectOrNull(schema, "tool.input_schema")
                : null);
    }
}

/// <summary>
/// What the host knows about the call: <c>CheckContext</c> in <c>airlock.check/v1</c>. There
/// is no identity field: <c>airlock serve</c> decides for the principal its bearer token
/// names, never one a request claims.
/// </summary>
public sealed record CheckContext
{
    private static readonly HashSet<string> Keys = new() { "metadata", "session_id", "tool_call_id" };

    /// <summary>Host declarations the gates read (<c>transport</c>, <c>model_id</c>, <c>airlock_tier</c>, ...).</summary>
    [JsonPropertyName("metadata")]
    public JsonObject? Metadata { get; init; }

    /// <summary>The session the call belongs to.</summary>
    [JsonPropertyName("session_id")]
    public string? SessionId { get; init; }

    /// <summary>The host's id for this call.</summary>
    [JsonPropertyName("tool_call_id")]
    public string? ToolCallId { get; init; }

    internal static CheckContext FromElement(JsonElement element)
    {
        WireJson.RequireObject(element, "context");
        WireJson.OnlyKeys(element, Keys, "context");
        return new CheckContext
        {
            Metadata = element.TryGetProperty("metadata", out JsonElement metadata)
                ? WireJson.Object(metadata, "context.metadata")
                : null,
            SessionId = element.TryGetProperty("session_id", out JsonElement session)
                ? WireJson.StringOrNull(session, "context.session_id")
                : null,
            ToolCallId = element.TryGetProperty("tool_call_id", out JsonElement call)
                ? WireJson.StringOrNull(call, "context.tool_call_id")
                : null,
        };
    }
}

/// <summary>
/// <c>airlock.check/v1</c>: may this tool call run? Arguments and schemas are
/// <see cref="JsonObject"/>s, so what is checked is exactly the JSON the tool will get.
/// </summary>
/// <param name="Tool">The tool being called.</param>
/// <param name="Arguments">The call's arguments, or null for none.</param>
public sealed record CheckRequest(
    [property: JsonPropertyName("tool")] CheckTool Tool,
    [property: JsonPropertyName("arguments")] JsonObject? Arguments = null)
{
    /// <summary>The request format this client sends.</summary>
    public const string SchemaId = "airlock.check/v1";

    private static readonly HashSet<string> Keys =
        new() { "schema", "request_id", "host", "tool", "arguments", "context" };

    /// <summary>Always <see cref="SchemaId"/>.</summary>
    [JsonPropertyName("schema")]
    public string Schema { get; init; } = SchemaId;

    /// <summary>An id echoed in the verdict.</summary>
    [JsonPropertyName("request_id")]
    public string? RequestId { get; init; }

    /// <summary>The calling host (<c>claude-code</c>, <c>codex</c>, ...).</summary>
    [JsonPropertyName("host")]
    public string? Host { get; init; }

    /// <summary>What the host knows about the call.</summary>
    [JsonPropertyName("context")]
    public CheckContext? Context { get; init; }

    /// <summary>The request as UTF-8 JSON, the body <c>POST /v1/check</c> sends.</summary>
    /// <exception cref="JsonException">A value cannot be written as JSON as given.</exception>
    public byte[] ToUtf8Json()
    {
        WireJson.CheckText(Schema, "schema");
        WireJson.CheckText(RequestId, "request_id");
        WireJson.CheckText(Host, "host");
        if (Tool is not null)
        {
            WireJson.CheckText(Tool.Name, "tool.name");
            WireJson.CheckWritable(Tool.InputSchema, "tool.input_schema");
        }
        WireJson.CheckWritable(Arguments, "arguments");
        if (Context is not null)
        {
            WireJson.CheckWritable(Context.Metadata, "context.metadata");
            WireJson.CheckText(Context.SessionId, "context.session_id");
            WireJson.CheckText(Context.ToolCallId, "context.tool_call_id");
        }
        try
        {
            return JsonSerializer.SerializeToUtf8Bytes(this, WireJson.Options);
        }
        catch (System.ArgumentException e)
        {
            throw new JsonException("the request cannot be written as JSON: " + e.Message, e);
        }
        catch (System.InvalidOperationException e)
        {
            throw new JsonException("the request cannot be written as JSON: " + e.Message, e);
        }
    }

    /// <summary>The request as JSON text.</summary>
    /// <exception cref="JsonException">A value cannot be written as JSON as given.</exception>
    public string ToJson() => Encoding.UTF8.GetString(ToUtf8Json());

    /// <summary>
    /// Reads an <c>airlock.check/v1</c> request strictly: an unknown key, a wrong type, a
    /// repeated key or another schema is refused, so nothing in the text is silently dropped.
    /// </summary>
    /// <exception cref="JsonException"><paramref name="json"/> is not such a request.</exception>
    public static CheckRequest FromJson(string json)
    {
        using JsonDocument document = WireJson.Parse(json);
        JsonElement root = document.RootElement;
        WireJson.RequireObject(root, "the request");
        WireJson.OnlyKeys(root, Keys, "the request");
        if (WireJson.String(WireJson.Require(root, "schema", "the request"), "schema") != SchemaId)
        {
            throw new JsonException($"the request's schema is not {SchemaId}");
        }
        return new CheckRequest(
            CheckTool.FromElement(WireJson.Require(root, "tool", "the request")),
            root.TryGetProperty("arguments", out JsonElement arguments)
                ? WireJson.Object(arguments, "arguments")
                : null)
        {
            RequestId = root.TryGetProperty("request_id", out JsonElement id)
                ? WireJson.StringOrNull(id, "request_id")
                : null,
            Host = root.TryGetProperty("host", out JsonElement host)
                ? WireJson.StringOrNull(host, "host")
                : null,
            Context = root.TryGetProperty("context", out JsonElement context)
                ? CheckContext.FromElement(context)
                : null,
        };
    }
}
