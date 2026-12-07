package io.github.sattyamjjain.agentairlock.client;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Strict reads of parsed JSON values, shared by the request and verdict models. */
final class Wire {

    private Wire() {}

    /** A shallow, unmodifiable copy that keeps null values; null stays null. */
    static Map<String, Object> copy(Map<String, Object> map) {
        return map == null ? null : Collections.unmodifiableMap(new LinkedHashMap<>(map));
    }

    /** {@code value} as a JSON object, or a {@link Json.JsonException} naming {@code what}. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> object(Object value, String what) {
        if (!(value instanceof Map<?, ?> map)) {
            throw new Json.JsonException(what + " is not an object");
        }
        for (Object key : map.keySet()) {
            if (!(key instanceof String)) {
                throw new Json.JsonException(what + " has a key that is not a string");
            }
        }
        return (Map<String, Object>) map;
    }

    /** {@code value} as a JSON object or null. */
    static Map<String, Object> objectOrNull(Object value, String what) {
        return value == null ? null : object(value, what);
    }

    /** {@code value} as a string, or an error naming {@code what}. */
    static String string(Object value, String what) {
        if (!(value instanceof String s)) {
            throw new Json.JsonException(what + " is not a string");
        }
        return s;
    }

    /** {@code value} as a string or null. */
    static String stringOrNull(Object value, String what) {
        return value == null ? null : string(value, what);
    }

    /** {@code value} as a list of strings. */
    static List<String> strings(Object value, String what) {
        if (!(value instanceof List<?> list)) {
            throw new Json.JsonException(what + " is not an array");
        }
        for (Object item : list) {
            string(item, what + " item");
        }
        @SuppressWarnings("unchecked")
        List<String> strings = (List<String>) list;
        return List.copyOf(strings);
    }

    /** {@code value} as a list of objects. */
    static List<Map<String, Object>> objects(Object value, String what) {
        if (!(value instanceof List<?> list)) {
            throw new Json.JsonException(what + " is not an array");
        }
        for (Object item : list) {
            object(item, what + " item");
        }
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> objects = (List<Map<String, Object>>) list;
        return List.copyOf(objects);
    }

    /** Refuses any key of {@code map} that is not in {@code known}. */
    static void onlyKeys(Map<String, Object> map, Set<String> known, String what) {
        for (String key : map.keySet()) {
            if (!known.contains(key)) {
                throw new Json.JsonException(what + " has an unknown key \"" + key + "\"");
            }
        }
    }

    /** Puts {@code value} under {@code key} unless it is null. */
    static void putIfSet(Map<String, Object> out, String key, Object value) {
        if (value != null) {
            out.put(key, value);
        }
    }
}
