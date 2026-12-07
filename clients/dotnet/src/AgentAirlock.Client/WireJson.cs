using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace AgentAirlock.Client;

/// <summary>
/// Strict reading and checked writing of the wire format. A repeated key, a string that is
/// not valid UTF-16, a number a double cannot carry, a comment, a trailing comma and nesting
/// past <see cref="MaxDepth"/> are refused when reading; a value that cannot be written as
/// the same JSON the caller built (a non-finite number, an unpaired surrogate) is refused
/// when writing, never replaced.
/// </summary>
internal static class WireJson
{
    /// <summary>The deepest nesting read or written.</summary>
    internal const int MaxDepth = 256;

    internal static readonly JsonSerializerOptions Options = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower, allowIntegerValues: false) },
        MaxDepth = MaxDepth,
    };

    private static readonly JsonDocumentOptions DocumentOptions = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = MaxDepth,
    };

    /// <summary>Parses <paramref name="utf8"/> as one strict JSON document.</summary>
    /// <exception cref="JsonException">It is not one.</exception>
    internal static JsonDocument Parse(ReadOnlyMemory<byte> utf8)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(utf8, DocumentOptions);
        }
        catch (ArgumentException e)
        {
            throw new JsonException("not JSON: " + e.Message, e);
        }
        try
        {
            Validate(document.RootElement, 0);
        }
        catch
        {
            document.Dispose();
            throw;
        }
        return document;
    }

    /// <summary>Parses <paramref name="text"/> as one strict JSON document.</summary>
    internal static JsonDocument Parse(string text) =>
        Parse(System.Text.Encoding.UTF8.GetBytes(text));

    private static void Validate(JsonElement element, int depth)
    {
        if (depth > MaxDepth)
        {
            throw new JsonException($"not JSON: nesting deeper than {MaxDepth} levels");
        }
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    // Reading the name also checks that its escapes form valid UTF-16.
                    if (!seen.Add(ReadText(() => property.Name)))
                    {
                        throw new JsonException($"not JSON: the key \"{property.Name}\" appears twice");
                    }
                    Validate(property.Value, depth + 1);
                }
                break;
            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray())
                {
                    Validate(item, depth + 1);
                }
                break;
            case JsonValueKind.String:
                ReadText(() => element.GetString());
                break;
            case JsonValueKind.Number:
                if (!element.TryGetDouble(out double value) || !double.IsFinite(value))
                {
                    throw new JsonException("not JSON: a number a double cannot carry");
                }
                break;
        }
    }

    private static string ReadText(Func<string?> read)
    {
        string? text;
        try
        {
            text = read();
        }
        catch (InvalidOperationException e)
        {
            throw new JsonException("not JSON: a string that is not valid UTF-16", e);
        }
        if (text is null || !IsWellFormed(text))
        {
            throw new JsonException("not JSON: a string that is not valid UTF-16");
        }
        return text;
    }

    /// <summary>Whether <paramref name="text"/> has no unpaired surrogate.</summary>
    internal static bool IsWellFormed(string text)
    {
        for (int i = 0; i < text.Length; i++)
        {
            if (char.IsHighSurrogate(text[i]))
            {
                if (i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
                {
                    i++;
                    continue;
                }
                return false;
            }
            if (char.IsLowSurrogate(text[i]))
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>
    /// Refuses a node the writer would change or refuse: an unpaired surrogate in a key or a
    /// string, a non-finite number, nesting past <see cref="MaxDepth"/>.
    /// </summary>
    /// <exception cref="JsonException">The node cannot be written as given.</exception>
    internal static void CheckWritable(JsonNode? node, string what, int depth = 0)
    {
        if (depth > MaxDepth)
        {
            throw new JsonException($"{what} is nested deeper than {MaxDepth} levels");
        }
        switch (node)
        {
            case null:
                return;
            case JsonObject map:
                foreach (KeyValuePair<string, JsonNode?> entry in map)
                {
                    CheckText(entry.Key, what);
                    CheckWritable(entry.Value, what, depth + 1);
                }
                return;
            case JsonArray list:
                foreach (JsonNode? item in list)
                {
                    CheckWritable(item, what, depth + 1);
                }
                return;
            case JsonValue value:
                JsonValueKind kind;
                try
                {
                    // A non-finite double throws here: the writer cannot represent it.
                    kind = value.GetValueKind();
                }
                catch (ArgumentException e)
                {
                    throw new JsonException($"{what} holds a value JSON cannot carry", e);
                }
                switch (kind)
                {
                    case JsonValueKind.String:
                        CheckText(value.GetValue<string>(), what);
                        break;
                    case JsonValueKind.Number:
                        if (value.TryGetValue(out double d) && !double.IsFinite(d))
                        {
                            throw new JsonException($"{what} holds a number JSON cannot carry");
                        }
                        if (value.TryGetValue(out float f) && !float.IsFinite(f))
                        {
                            throw new JsonException($"{what} holds a number JSON cannot carry");
                        }
                        break;
                }
                return;
        }
    }

    /// <summary>
    /// Refuses a string with an unpaired surrogate, which UTF-8 cannot carry. The
    /// System.Text.Json writer (net8.0) writes one as U+FFFD instead, so the server would
    /// check a string the tool never gets.
    /// </summary>
    internal static void CheckText(string? text, string what)
    {
        if (text is not null && !IsWellFormed(text))
        {
            throw new JsonException($"{what} holds an unpaired surrogate");
        }
    }

    // -- strict reads of a parsed element ------------------------------------------------

    internal static string String(JsonElement element, string what) =>
        element.ValueKind == JsonValueKind.String
            ? element.GetString()!
            : throw new JsonException($"{what} is not a string");

    internal static string? StringOrNull(JsonElement element, string what) =>
        element.ValueKind == JsonValueKind.Null ? null : String(element, what);

    internal static JsonObject Object(JsonElement element, string what) =>
        element.ValueKind == JsonValueKind.Object
            ? JsonObject.Create(element.Clone())!
            : throw new JsonException($"{what} is not an object");

    internal static JsonObject? ObjectOrNull(JsonElement element, string what) =>
        element.ValueKind == JsonValueKind.Null ? null : Object(element, what);

    internal static JsonElement Require(JsonElement map, string key, string what) =>
        map.TryGetProperty(key, out JsonElement value)
            ? value
            : throw new JsonException($"{what} has no {key}");

    internal static void OnlyKeys(JsonElement map, ISet<string> known, string what)
    {
        foreach (JsonProperty property in map.EnumerateObject())
        {
            if (!known.Contains(property.Name))
            {
                throw new JsonException($"{what} has an unknown key \"{property.Name}\"");
            }
        }
    }

    internal static void RequireObject(JsonElement element, string what)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new JsonException($"{what} is not an object");
        }
    }
}
