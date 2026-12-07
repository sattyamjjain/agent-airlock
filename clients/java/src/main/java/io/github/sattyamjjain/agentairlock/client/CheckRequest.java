package io.github.sattyamjjain.agentairlock.client;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * {@code airlock.check/v1}: may this tool call run?
 *
 * <p>Argument values are what JSON can carry: {@code null}, {@link String},
 * {@link Boolean}, {@link Long}, {@link Integer}, {@link Short}, {@link Byte},
 * {@link java.math.BigInteger}, a finite {@link Double} or {@link Float},
 * {@link java.math.BigDecimal}, a {@link Map} with string keys, a
 * {@link java.util.Collection} or an {@code Object[]} of these. A check whose request holds
 * anything else is refused before anything is sent.
 *
 * @param schema always {@link #SCHEMA}; null is read as it
 * @param requestId an id echoed in the verdict, or null
 * @param host the calling host ({@code claude-code}, {@code codex}, ...), or null
 * @param tool the tool being called
 * @param arguments the call's arguments, or null for none
 * @param context what the host knows about the call, or null
 */
public record CheckRequest(
        String schema,
        String requestId,
        String host,
        CheckTool tool,
        Map<String, Object> arguments,
        CheckContext context) {

    /** The request format this client sends. */
    public static final String SCHEMA = "airlock.check/v1";

    private static final Set<String> KEYS =
            Set.of("schema", "request_id", "host", "tool", "arguments", "context");

    /** Fills a null schema and copies the arguments map (shallowly). */
    public CheckRequest {
        if (schema == null) {
            schema = SCHEMA;
        }
        arguments = Wire.copy(arguments);
    }

    /** A request for {@code tool} with {@code arguments} and nothing else set. */
    public static CheckRequest of(CheckTool tool, Map<String, Object> arguments) {
        return new CheckRequest(SCHEMA, null, null, tool, arguments, null);
    }

    /** This request with {@code requestId} set. */
    public CheckRequest withRequestId(String requestId) {
        return new CheckRequest(schema, requestId, host, tool, arguments, context);
    }

    /** This request with {@code host} set. */
    public CheckRequest withHost(String host) {
        return new CheckRequest(schema, requestId, host, tool, arguments, context);
    }

    /** This request with {@code context} set. */
    public CheckRequest withContext(CheckContext context) {
        return new CheckRequest(schema, requestId, host, tool, arguments, context);
    }

    /**
     * The request as JSON text, the body {@code POST /v1/check} sends.
     *
     * @throws IllegalArgumentException when a value cannot be written as JSON
     */
    public String toJson() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("schema", schema);
        Wire.putIfSet(out, "request_id", requestId);
        Wire.putIfSet(out, "host", host);
        out.put("tool", tool == null ? null : tool.toJsonValue());
        Wire.putIfSet(out, "arguments", arguments);
        Wire.putIfSet(out, "context", context == null ? null : context.toJsonValue());
        return Json.write(out);
    }

    /**
     * Reads an {@code airlock.check/v1} request strictly: an unknown key, a wrong type, a
     * repeated key or another schema is refused, so nothing in the text is silently dropped.
     *
     * @throws IllegalArgumentException when {@code json} is not such a request
     */
    public static CheckRequest fromJson(String json) {
        Map<String, Object> map = Wire.object(Json.parse(json), "the request");
        Wire.onlyKeys(map, KEYS, "the request");
        if (!SCHEMA.equals(map.get("schema"))) {
            throw new Json.JsonException("the request's schema is not " + SCHEMA);
        }
        if (!map.containsKey("tool")) {
            throw new Json.JsonException("the request names no tool");
        }
        Object arguments = map.get("arguments");
        if (map.containsKey("arguments") && arguments == null) {
            throw new Json.JsonException("arguments is not an object");
        }
        Object context = map.get("context");
        return new CheckRequest(
                SCHEMA,
                Wire.stringOrNull(map.get("request_id"), "request_id"),
                Wire.stringOrNull(map.get("host"), "host"),
                CheckTool.fromJsonValue(map.get("tool")),
                Wire.objectOrNull(arguments, "arguments"),
                map.containsKey("context") ? CheckContext.fromJsonValue(context) : null);
    }
}
