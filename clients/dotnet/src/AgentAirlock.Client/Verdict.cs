using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace AgentAirlock.Client;

/// <summary>A verdict's decision: the <c>decision</c> enum of <c>airlock.verdict/v1</c>.</summary>
public enum Decision
{
    /// <summary>The call may run (with <see cref="Verdict.UpdatedArguments"/> when that is set).</summary>
    Allow,

    /// <summary>The call must not run.</summary>
    Deny,

    /// <summary>
    /// The policy escalated the call and every later gate passed: the host should ask the
    /// person. A host that cannot ask treats it as a deny.
    /// </summary>
    Ask,
}

/// <summary>
/// <c>airlock.verdict/v1</c>: the decision on one call. <see cref="Reason"/> and
/// <see cref="FixHints"/> are written for the model; <see cref="RuleId"/> and
/// <see cref="PolicyLayer"/> are for the operator. When <see cref="UpdatedArguments"/> is set,
/// the call may run only with those arguments.
/// </summary>
public sealed record Verdict
{
    /// <summary>The verdict format this client reads.</summary>
    public const string SchemaId = "airlock.verdict/v1";

    /// <summary>Always <see cref="SchemaId"/>.</summary>
    [JsonPropertyName("schema")]
    public string Schema { get; init; } = SchemaId;

    /// <summary>The request's id, or <c>client</c> for a refusal made here.</summary>
    [JsonPropertyName("request_id")]
    public required string RequestId { get; init; }

    /// <summary>Allow, deny or ask.</summary>
    [JsonPropertyName("decision")]
    public required Decision Decision { get; init; }

    /// <summary>Why, for the model; starts <c>AIRLOCK_BLOCK</c> on a refusal.</summary>
    [JsonPropertyName("reason")]
    public string? Reason { get; init; }

    /// <summary>What the model could change; never null.</summary>
    [JsonPropertyName("fix_hints")]
    public IReadOnlyList<string> FixHints { get; init; } = Array.Empty<string>();

    /// <summary>The refusal's kind (<c>path_violation</c>, ...).</summary>
    [JsonPropertyName("block_reason")]
    public string? BlockReason { get; init; }

    /// <summary>The rule that decided, for the operator.</summary>
    [JsonPropertyName("rule_id")]
    public string? RuleId { get; init; }

    /// <summary>The layer that decided, for the operator.</summary>
    [JsonPropertyName("policy_layer")]
    public string? PolicyLayer { get; init; }

    /// <summary>Whether asking again may help, or null when the server does not say.</summary>
    [JsonPropertyName("retryable")]
    public bool? Retryable { get; init; }

    /// <summary>The arguments the gates passed on, when they differ from the call's.</summary>
    [JsonPropertyName("updated_arguments")]
    public JsonObject? UpdatedArguments { get; init; }

    /// <summary>Refusals a shadow-mode policy recorded without enforcing; never null.</summary>
    [JsonPropertyName("shadow_refusals")]
    public IReadOnlyList<JsonObject> ShadowRefusals { get; init; } = Array.Empty<JsonObject>();

    /// <summary>The digest of the policy that decided.</summary>
    [JsonPropertyName("policy_digest")]
    public string? PolicyDigest { get; init; }

    /// <summary>The digest of the tool and arguments (empty for a refusal made here).</summary>
    [JsonPropertyName("input_digest")]
    public required string InputDigest { get; init; }

    /// <summary>Whether the call may run: the decision is <see cref="Decision.Allow"/>.</summary>
    [JsonIgnore]
    public bool IsAllowed => Decision == Decision.Allow;

    /// <summary>
    /// A <c>deny</c> verdict for a check that could not be made. <paramref name="retryable"/>
    /// is true only where trying again may help (no answer, a timeout, a server error): a
    /// refused token or a malformed request fails the same way every time.
    /// </summary>
    public static Verdict Refusal(string reason, string? requestId = null, bool retryable = true) => new()
    {
        RequestId = requestId ?? "client",
        Decision = Decision.Deny,
        Reason = $"AIRLOCK_BLOCK: {reason}, so the call is refused",
        FixHints = new[]
        {
            retryable
                ? "The operator can check that airlock serve is running and reachable"
                : "The operator can check the client's configuration (URL, token) and the request",
        },
        BlockReason = "policy_indeterminate",
        RuleId = "client_error",
        Retryable = retryable,
        InputDigest = "",
    };

    /// <summary>The verdict as JSON text (null fields left out).</summary>
    public string ToJson() => JsonSerializer.Serialize(this, WireJson.Options);

    /// <summary>
    /// Reads a verdict strictly: <c>request_id</c>, <c>decision</c> and <c>input_digest</c>
    /// must be there, and every field it knows must have its schema's type. A key it does not
    /// know is ignored, so a newer server's additions do not break it.
    /// </summary>
    /// <exception cref="JsonException"><paramref name="json"/> is not a verdict.</exception>
    public static Verdict FromJson(string json) => FromUtf8(Encoding.UTF8.GetBytes(json));

    internal static Verdict FromUtf8(ReadOnlyMemory<byte> utf8)
    {
        using JsonDocument document = WireJson.Parse(utf8);
        return FromElement(document.RootElement);
    }

    internal static Verdict FromElement(JsonElement root)
    {
        WireJson.RequireObject(root, "the verdict");
        if (root.TryGetProperty("schema", out JsonElement schema)
            && !(schema.ValueKind == JsonValueKind.String && schema.GetString() == SchemaId))
        {
            throw new JsonException($"the verdict's schema is not {SchemaId}");
        }
        JsonElement decision = WireJson.Require(root, "decision", "the verdict");
        Decision parsed = (decision.ValueKind == JsonValueKind.String ? decision.GetString() : null) switch
        {
            "allow" => Decision.Allow,
            "deny" => Decision.Deny,
            "ask" => Decision.Ask,
            _ => throw new JsonException("the verdict's decision is not allow, deny or ask"),
        };
        bool? retryable = null;
        if (root.TryGetProperty("retryable", out JsonElement retry) && retry.ValueKind != JsonValueKind.Null)
        {
            retryable = retry.ValueKind switch
            {
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                _ => throw new JsonException("retryable is not a boolean"),
            };
        }
        return new Verdict
        {
            RequestId = WireJson.String(WireJson.Require(root, "request_id", "the verdict"), "request_id"),
            Decision = parsed,
            Reason = Optional(root, "reason"),
            FixHints = root.TryGetProperty("fix_hints", out JsonElement hints)
                ? Items(hints, "fix_hints", item => WireJson.String(item, "fix_hints item"))
                : Array.Empty<string>(),
            BlockReason = Optional(root, "block_reason"),
            RuleId = Optional(root, "rule_id"),
            PolicyLayer = Optional(root, "policy_layer"),
            Retryable = retryable,
            UpdatedArguments = root.TryGetProperty("updated_arguments", out JsonElement updated)
                ? WireJson.ObjectOrNull(updated, "updated_arguments")
                : null,
            ShadowRefusals = root.TryGetProperty("shadow_refusals", out JsonElement shadow)
                ? Items(shadow, "shadow_refusals", item => WireJson.Object(item, "shadow_refusals item"))
                : Array.Empty<JsonObject>(),
            PolicyDigest = Optional(root, "policy_digest"),
            InputDigest = WireJson.String(WireJson.Require(root, "input_digest", "the verdict"), "input_digest"),
        };
    }

    private static string? Optional(JsonElement root, string key) =>
        root.TryGetProperty(key, out JsonElement value) ? WireJson.StringOrNull(value, key) : null;

    private static T[] Items<T>(JsonElement element, string what, Func<JsonElement, T> read) =>
        element.ValueKind == JsonValueKind.Array
            ? element.EnumerateArray().Select(read).ToArray()
            : throw new JsonException($"{what} is not an array");
}
