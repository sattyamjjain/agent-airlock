package io.github.sattyamjjain.agentairlock.client;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * The tool being called: {@code CheckTool} in {@code airlock.check/v1}.
 *
 * @param name the tool's name
 * @param inputSchema the tool's input JSON Schema; null means it takes no arguments, so any
 *     argument is a ghost argument. Properties may carry {@code x-airlock-role} or
 *     {@code x-airlock}.
 */
public record CheckTool(String name, Map<String, Object> inputSchema) {

    private static final Set<String> KEYS = Set.of("name", "input_schema");

    /** Copies the schema map (shallowly), so a later change to the caller's map is not sent. */
    public CheckTool {
        inputSchema = Wire.copy(inputSchema);
    }

    Map<String, Object> toJsonValue() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("name", name);
        Wire.putIfSet(out, "input_schema", inputSchema);
        return out;
    }

    static CheckTool fromJsonValue(Object value) {
        Map<String, Object> map = Wire.object(value, "tool");
        Wire.onlyKeys(map, KEYS, "tool");
        return new CheckTool(
                Wire.string(map.get("name"), "tool.name"),
                Wire.objectOrNull(map.get("input_schema"), "tool.input_schema"));
    }
}
