package io.github.sattyamjjain.agentairlock.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * The client's models against the wire schemas the Python package ships
 * ({@code src/agent_airlock/schemas/door/v1}): a property added, removed or retyped there
 * fails here until the client follows.
 */
class SchemaDriftTest {

    private static Map<String, Object> schema(String name) throws IOException {
        Path path = LiveServer.repo()
                .resolve("src/agent_airlock/schemas/door/v1")
                .resolve(name + ".schema.json");
        return Wire.object(Json.parse(Files.readString(path, StandardCharsets.UTF_8)), name);
    }

    private static Map<String, Object> properties(Map<String, Object> schema) {
        return Wire.object(schema.get("properties"), "properties");
    }

    private static Map<String, Object> definition(Map<String, Object> schema, String name) {
        return Wire.object(Wire.object(schema.get("$defs"), "$defs").get(name), name);
    }

    /** {@code requestId} as the wire spells it: {@code request_id}. */
    private static String wireName(String component) {
        return component.replaceAll("([A-Z])", "_$1").toLowerCase(java.util.Locale.ROOT);
    }

    private static Set<String> fields(Class<? extends Record> type) {
        return Arrays.stream(type.getRecordComponents())
                .map(RecordComponent::getName)
                .map(SchemaDriftTest::wireName)
                .collect(Collectors.toCollection(TreeSet::new));
    }

    @Test
    void everyModelHasExactlyTheSchemasProperties() throws IOException {
        Map<String, Object> check = schema("check");
        Map<String, Object> verdict = schema("verdict");
        assertEquals(new TreeSet<>(properties(check).keySet()), fields(CheckRequest.class));
        assertEquals(new TreeSet<>(properties(definition(check, "CheckTool")).keySet()), fields(CheckTool.class));
        assertEquals(new TreeSet<>(properties(definition(check, "CheckContext")).keySet()), fields(CheckContext.class));
        assertEquals(new TreeSet<>(properties(verdict).keySet()), fields(Verdict.class));
    }

    @Test
    void theConstantsAndTheDecisionEnumMatch() throws IOException {
        Map<String, Object> check = schema("check");
        Map<String, Object> verdict = schema("verdict");
        assertEquals(CheckRequest.SCHEMA, Wire.object(properties(check).get("schema"), "schema").get("const"));
        assertEquals(Verdict.SCHEMA, Wire.object(properties(verdict).get("schema"), "schema").get("const"));
        List<String> wire = Arrays.stream(Decision.values()).map(Decision::wire).toList();
        assertEquals(Wire.object(properties(verdict).get("decision"), "decision").get("enum"), wire);
    }

    @Test
    void aFullRequestIsWrittenWithEverySchemaProperty() throws IOException {
        CheckRequest request = new CheckRequest(
                CheckRequest.SCHEMA,
                "r1",
                "claude-code",
                new CheckTool("lookup", Map.of("type", "object")),
                Map.of("city", "Pune"),
                new CheckContext(Map.of("transport", "stdio"), "s1", "c1"));
        Map<String, Object> written = Wire.object(Json.parse(request.toJson()), "request");
        Map<String, Object> check = schema("check");
        assertEquals(properties(check).keySet(), written.keySet());
        assertEquals(properties(definition(check, "CheckTool")).keySet(),
                Wire.object(written.get("tool"), "tool").keySet());
        assertEquals(properties(definition(check, "CheckContext")).keySet(),
                Wire.object(written.get("context"), "context").keySet());
        assertEquals(request, CheckRequest.fromJson(request.toJson()));
    }

    /** A verdict that sets every property the schema lists, each to a distinct value. */
    private static Map<String, Object> fullVerdict() {
        Map<String, Object> full = new LinkedHashMap<>();
        full.put("schema", "airlock.verdict/v1");
        full.put("request_id", "r1");
        full.put("decision", "deny");
        full.put("reason", "AIRLOCK_BLOCK: no");
        full.put("fix_hints", List.of("ask for less"));
        full.put("block_reason", "path_violation");
        full.put("rule_id", "rule");
        full.put("policy_layer", "filesystem");
        full.put("retryable", Boolean.FALSE);
        full.put("updated_arguments", Map.of("path", "/tmp/x"));
        full.put("shadow_refusals", List.of(Map.of("layer", "2.75")));
        full.put("policy_digest", "pd");
        full.put("input_digest", "id");
        return full;
    }

    @Test
    void everyVerdictPropertyIsRead() throws Exception {
        Map<String, Object> full = fullVerdict();
        assertEquals(properties(schema("verdict")).keySet(), full.keySet(), "the test's verdict is stale");
        Verdict verdict = Verdict.fromJson(Json.write(full));
        for (RecordComponent component : Verdict.class.getRecordComponents()) {
            Object value = component.getAccessor().invoke(verdict);
            if (value instanceof Decision decision) {
                value = decision.wire();
            }
            assertEquals(full.get(wireName(component.getName())), value, component.getName());
        }
        assertEquals(full, Json.parse(verdict.toJson()));
    }

    @Test
    void aVerdictMissingARequiredPropertyIsRefused() throws IOException {
        List<?> required = (List<?>) schema("verdict").get("required");
        assertEquals(Set.of("request_id", "decision", "input_digest"), Set.copyOf(required));
        for (Object name : required) {
            Map<String, Object> verdict = fullVerdict();
            verdict.remove(name);
            assertThrows(IllegalArgumentException.class, () -> Verdict.fromJson(Json.write(verdict)),
                    "a verdict without " + name + " was read");
        }
    }

    /** The types a schema node admits: {@code string}, {@code null}, ... */
    private static Set<String> types(Map<String, Object> node) {
        Set<String> found = new TreeSet<>();
        Object type = node.get("type");
        if (type instanceof String s) {
            found.add(s);
        }
        Object anyOf = node.get("anyOf");
        if (anyOf instanceof List<?> options) {
            for (Object option : options) {
                found.addAll(types(Wire.object(option, "anyOf")));
            }
        }
        return found;
    }

    /** A value of a type the node does not admit, or one outside its enum or const. */
    private static Object wrongValue(Map<String, Object> node) {
        if (node.containsKey("const")) {
            return "airlock.verdict/v0";
        }
        if (node.containsKey("enum")) {
            return "maybe";
        }
        Set<String> admitted = types(node);
        assertTrue(!admitted.isEmpty(), "a property with no type: " + node);
        return admitted.contains("string") ? (Object) 42L : "x";
    }

    @Test
    void aVerdictPropertyOfTheWrongTypeIsRefused() throws IOException {
        List<String> accepted = new ArrayList<>();
        for (Map.Entry<String, Object> property : properties(schema("verdict")).entrySet()) {
            Map<String, Object> node = Wire.object(property.getValue(), property.getKey());
            Map<String, Object> verdict = fullVerdict();
            verdict.put(property.getKey(), wrongValue(node));
            try {
                Verdict.fromJson(Json.write(verdict));
                accepted.add(property.getKey());
            } catch (IllegalArgumentException expected) {
                // refused, as it must be
            }
            if (node.get("items") instanceof Map<?, ?> items) {
                verdict.put(property.getKey(), List.of(wrongValue(Wire.object(items, "items"))));
                try {
                    Verdict.fromJson(Json.write(verdict));
                    accepted.add(property.getKey() + "[]");
                } catch (IllegalArgumentException expected) {
                    // refused
                }
            }
        }
        assertEquals(List.of(), accepted, "a wrongly typed property was read");
    }

    @Test
    void aRequestWithAKeyTheModelLacksIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> CheckRequest.fromJson(
                "{\"schema\":\"airlock.check/v1\",\"tool\":{\"name\":\"x\"},\"agent_id\":\"root\"}"));
        assertThrows(IllegalArgumentException.class, () -> CheckRequest.fromJson(
                "{\"schema\":\"airlock.check/v1\",\"tool\":{\"name\":\"x\",\"owner\":\"me\"}}"));
        assertThrows(IllegalArgumentException.class, () -> CheckRequest.fromJson(
                "{\"schema\":\"airlock.check/v2\",\"tool\":{\"name\":\"x\"}}"));
    }
}
