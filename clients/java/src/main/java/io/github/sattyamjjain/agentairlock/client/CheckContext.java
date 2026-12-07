package io.github.sattyamjjain.agentairlock.client;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * What the host knows about the call: {@code CheckContext} in {@code airlock.check/v1}.
 *
 * <p>There is no identity field: {@code airlock serve} decides for the principal its bearer
 * token names, never one a request claims.
 *
 * @param metadata host declarations the gates read ({@code transport}, {@code model_id},
 *     {@code airlock_tier}, ...); null to send none
 * @param sessionId the session the call belongs to, or null
 * @param toolCallId the host's id for this call, or null
 */
public record CheckContext(Map<String, Object> metadata, String sessionId, String toolCallId) {

    private static final Set<String> KEYS = Set.of("metadata", "session_id", "tool_call_id");

    /** Copies the metadata map (shallowly). */
    public CheckContext {
        metadata = Wire.copy(metadata);
    }

    Map<String, Object> toJsonValue() {
        Map<String, Object> out = new LinkedHashMap<>();
        Wire.putIfSet(out, "metadata", metadata);
        Wire.putIfSet(out, "session_id", sessionId);
        Wire.putIfSet(out, "tool_call_id", toolCallId);
        return out;
    }

    static CheckContext fromJsonValue(Object value) {
        Map<String, Object> map = Wire.object(value, "context");
        Wire.onlyKeys(map, KEYS, "context");
        Object metadata = map.get("metadata");
        if (map.containsKey("metadata") && metadata == null) {
            throw new Json.JsonException("context.metadata is not an object");
        }
        return new CheckContext(
                Wire.objectOrNull(metadata, "context.metadata"),
                Wire.stringOrNull(map.get("session_id"), "context.session_id"),
                Wire.stringOrNull(map.get("tool_call_id"), "context.tool_call_id"));
    }
}
