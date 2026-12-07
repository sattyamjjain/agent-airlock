package io.github.sattyamjjain.agentairlock.client;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A small, strict JSON reader and writer (RFC 8259), so the client needs no runtime
 * dependency.
 *
 * <p>Reading: an object is an unmodifiable {@link LinkedHashMap} (a JSON {@code null} is a
 * Java {@code null} value, so {@code containsKey} tells it from an absent key), an array an
 * unmodifiable {@link List}, a string a {@link String}, a whole number a {@link Long} (a
 * {@link BigInteger} past its range), any other number a {@link Double}, and {@code true} /
 * {@code false} a {@link Boolean}. A repeated key, a number a double cannot carry, a raw
 * control character in a string, trailing text and nesting deeper than {@link #MAX_DEPTH}
 * are refused: two readers must not see two different documents in one answer.
 *
 * <p>Writing takes the same types plus {@link Integer}, {@link Short}, {@link Byte},
 * {@link Float}, {@link BigDecimal}, any {@link Map} with string keys, any
 * {@link Collection} and {@code Object[]}. Anything else, a non-finite number, a string
 * holding an unpaired surrogate (UTF-8 cannot carry it, so the server would check a
 * different string) and a structure nested deeper than {@link #MAX_DEPTH} (a cycle) are
 * refused, never written as something else.
 */
final class Json {

    /** The deepest nesting read or written. */
    static final int MAX_DEPTH = 256;

    private Json() {}

    /** A document that is not JSON, or a value that cannot be written as JSON. */
    static final class JsonException extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;

        JsonException(String message) {
            super(message);
        }
    }

    // -- writing ------------------------------------------------------------------------

    /** The JSON text of {@code value}. */
    static String write(Object value) {
        StringBuilder out = new StringBuilder();
        write(value, out, 0);
        return out.toString();
    }

    private static void write(Object value, StringBuilder out, int depth) {
        if (depth > MAX_DEPTH) {
            throw new JsonException("the value is nested deeper than " + MAX_DEPTH + " levels");
        }
        if (value == null) {
            out.append("null");
        } else if (value instanceof String s) {
            writeString(s, out);
        } else if (value instanceof Boolean b) {
            out.append(b.booleanValue() ? "true" : "false");
        } else if (value instanceof Long
                || value instanceof Integer
                || value instanceof Short
                || value instanceof Byte
                || value instanceof BigInteger) {
            out.append(value);
        } else if (value instanceof Double || value instanceof Float) {
            double d = ((Number) value).doubleValue();
            if (Double.isNaN(d) || Double.isInfinite(d)) {
                throw new JsonException("the number " + value + " cannot be written as JSON");
            }
            out.append(value);
        } else if (value instanceof BigDecimal d) {
            out.append(d.toString());
        } else if (value instanceof Map<?, ?> map) {
            out.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!(entry.getKey() instanceof String key)) {
                    throw new JsonException("an object key is not a string: " + typeName(entry.getKey()));
                }
                if (!first) {
                    out.append(',');
                }
                first = false;
                writeString(key, out);
                out.append(':');
                write(entry.getValue(), out, depth + 1);
            }
            out.append('}');
        } else if (value instanceof Collection<?> items) {
            writeArray(items, out, depth);
        } else if (value instanceof Object[] items) {
            writeArray(java.util.Arrays.asList(items), out, depth);
        } else {
            throw new JsonException("a value of type " + typeName(value) + " cannot be written as JSON");
        }
    }

    private static void writeArray(Collection<?> items, StringBuilder out, int depth) {
        out.append('[');
        boolean first = true;
        for (Object item : items) {
            if (!first) {
                out.append(',');
            }
            first = false;
            write(item, out, depth + 1);
        }
        out.append(']');
    }

    private static String typeName(Object value) {
        return value == null ? "null" : value.getClass().getName();
    }

    private static void writeString(String s, StringBuilder out) {
        out.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                    out.append(c).append(s.charAt(i + 1));
                    i++;
                    continue;
                }
                throw new JsonException("a string holds an unpaired surrogate");
            }
            if (Character.isLowSurrogate(c)) {
                throw new JsonException("a string holds an unpaired surrogate");
            }
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }

    // -- reading ------------------------------------------------------------------------

    /** The value {@code text} holds; {@link JsonException} when it is not one JSON document. */
    static Object parse(String text) {
        Reader reader = new Reader(text);
        reader.skipSpace();
        Object value = reader.value(0);
        reader.skipSpace();
        if (reader.pos != text.length()) {
            throw reader.fail("text after the document");
        }
        return value;
    }

    private static final class Reader {
        private final String text;
        private int pos;

        Reader(String text) {
            this.text = text;
        }

        JsonException fail(String why) {
            return new JsonException("not JSON: " + why + " at offset " + pos);
        }

        void skipSpace() {
            while (pos < text.length()) {
                char c = text.charAt(pos);
                if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
                    return;
                }
                pos++;
            }
        }

        Object value(int depth) {
            if (depth > MAX_DEPTH) {
                throw fail("nesting deeper than " + MAX_DEPTH + " levels");
            }
            if (pos >= text.length()) {
                throw fail("the document ends early");
            }
            char c = text.charAt(pos);
            return switch (c) {
                case '{' -> object(depth);
                case '[' -> array(depth);
                case '"' -> string();
                case 't' -> literal("true", Boolean.TRUE);
                case 'f' -> literal("false", Boolean.FALSE);
                case 'n' -> literal("null", null);
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        yield number();
                    }
                    throw fail("unexpected character");
                }
            };
        }

        private Object literal(String word, Object result) {
            if (!text.startsWith(word, pos)) {
                throw fail("unexpected word");
            }
            pos += word.length();
            return result;
        }

        private Map<String, Object> object(int depth) {
            pos++; // {
            Map<String, Object> map = new LinkedHashMap<>();
            skipSpace();
            if (pos < text.length() && text.charAt(pos) == '}') {
                pos++;
                return Collections.unmodifiableMap(map);
            }
            while (true) {
                skipSpace();
                if (pos >= text.length() || text.charAt(pos) != '"') {
                    throw fail("expected a string key");
                }
                String key = string();
                if (map.containsKey(key)) {
                    throw fail("the key \"" + key + "\" appears twice");
                }
                skipSpace();
                expect(':');
                skipSpace();
                map.put(key, value(depth + 1));
                skipSpace();
                if (pos < text.length() && text.charAt(pos) == ',') {
                    pos++;
                    continue;
                }
                expect('}');
                return Collections.unmodifiableMap(map);
            }
        }

        private List<Object> array(int depth) {
            pos++; // [
            List<Object> list = new ArrayList<>();
            skipSpace();
            if (pos < text.length() && text.charAt(pos) == ']') {
                pos++;
                return Collections.unmodifiableList(list);
            }
            while (true) {
                skipSpace();
                list.add(value(depth + 1));
                skipSpace();
                if (pos < text.length() && text.charAt(pos) == ',') {
                    pos++;
                    continue;
                }
                expect(']');
                return Collections.unmodifiableList(list);
            }
        }

        private void expect(char c) {
            if (pos >= text.length() || text.charAt(pos) != c) {
                throw fail("expected '" + c + "'");
            }
            pos++;
        }

        private String string() {
            pos++; // opening quote
            StringBuilder out = new StringBuilder();
            while (true) {
                if (pos >= text.length()) {
                    throw fail("an unterminated string");
                }
                char c = text.charAt(pos++);
                if (c == '"') {
                    return out.toString();
                }
                if (c < 0x20) {
                    throw fail("a control character in a string");
                }
                if (c != '\\') {
                    out.append(c);
                    continue;
                }
                if (pos >= text.length()) {
                    throw fail("an unterminated escape");
                }
                char e = text.charAt(pos++);
                switch (e) {
                    case '"' -> out.append('"');
                    case '\\' -> out.append('\\');
                    case '/' -> out.append('/');
                    case 'b' -> out.append('\b');
                    case 'f' -> out.append('\f');
                    case 'n' -> out.append('\n');
                    case 'r' -> out.append('\r');
                    case 't' -> out.append('\t');
                    case 'u' -> out.append(hex4());
                    default -> throw fail("an unknown escape");
                }
            }
        }

        private char hex4() {
            if (pos + 4 > text.length()) {
                throw fail("a short \\u escape");
            }
            int code = 0;
            for (int i = 0; i < 4; i++) {
                int digit = Character.digit(text.charAt(pos + i), 16);
                if (digit < 0) {
                    throw fail("a bad \\u escape");
                }
                code = code * 16 + digit;
            }
            pos += 4;
            return (char) code;
        }

        private Object number() {
            int start = pos;
            if (text.charAt(pos) == '-') {
                pos++;
            }
            if (pos >= text.length()) {
                throw fail("a bad number");
            }
            if (text.charAt(pos) == '0') {
                pos++;
            } else if (isDigit(pos)) {
                while (isDigit(pos)) {
                    pos++;
                }
            } else {
                throw fail("a bad number");
            }
            boolean whole = true;
            if (pos < text.length() && text.charAt(pos) == '.') {
                whole = false;
                pos++;
                if (!isDigit(pos)) {
                    throw fail("a bad fraction");
                }
                while (isDigit(pos)) {
                    pos++;
                }
            }
            if (pos < text.length() && (text.charAt(pos) == 'e' || text.charAt(pos) == 'E')) {
                whole = false;
                pos++;
                if (pos < text.length() && (text.charAt(pos) == '+' || text.charAt(pos) == '-')) {
                    pos++;
                }
                if (!isDigit(pos)) {
                    throw fail("a bad exponent");
                }
                while (isDigit(pos)) {
                    pos++;
                }
            }
            String literal = text.substring(start, pos);
            if (whole) {
                BigInteger big = new BigInteger(literal);
                return big.bitLength() < 64 ? (Object) big.longValue() : big;
            }
            double d = Double.parseDouble(literal);
            if (Double.isInfinite(d)) {
                throw fail("a number a double cannot carry");
            }
            return d;
        }

        private boolean isDigit(int at) {
            return at < text.length() && text.charAt(at) >= '0' && text.charAt(at) <= '9';
        }
    }
}
