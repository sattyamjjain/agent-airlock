package io.github.sattyamjjain.agentairlock.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The hand-written JSON reader and writer: strict, and never silently changes a value. */
class JsonTest {

    @Test
    void readsEveryKindOfValue() {
        Object value = Json.parse(" {\"a\":[1,-2.5,1e3,true,false,null,\"x\\n\\u00e9\\ud83d\\ude00\"],\"b\":{}} ");
        Map<?, ?> map = (Map<?, ?>) value;
        List<?> a = (List<?>) map.get("a");
        assertEquals(1L, a.get(0));
        assertEquals(-2.5, a.get(1));
        assertEquals(1000.0, a.get(2));
        assertEquals(Boolean.TRUE, a.get(3));
        assertEquals(Boolean.FALSE, a.get(4));
        assertNull(a.get(5));
        assertEquals("x\n\u00e9\ud83d\ude00", a.get(6));
        assertEquals(Map.of(), map.get("b"));
    }

    @Test
    void aWholeNumberPastLongIsABigInteger() {
        assertEquals(new BigInteger("123456789012345678901234567890"),
                Json.parse("123456789012345678901234567890"));
        assertEquals(Long.MIN_VALUE, Json.parse(Long.toString(Long.MIN_VALUE)));
    }

    @Test
    void refusesWhatIsNotOneStrictDocument() {
        for (String bad : List.of(
                "", "{", "[1,]", "{\"a\":1,}", "{\"a\":1,\"a\":2}", "01", "1.", ".5", "+1", "1e",
                "NaN", "Infinity", "1e400", "\"a\nb\"", "\"\\x\"", "\"\\u12\"", "tru", "{} {}",
                "{'a':1}", "[1] x", "{\"a\" 1}")) {
            assertThrows(IllegalArgumentException.class, () -> Json.parse(bad), bad);
        }
    }

    @Test
    void refusesNestingPastTheLimit() {
        String deep = "[".repeat(Json.MAX_DEPTH + 2) + "]".repeat(Json.MAX_DEPTH + 2);
        assertThrows(IllegalArgumentException.class, () -> Json.parse(deep));
        String fine = "[".repeat(Json.MAX_DEPTH) + "]".repeat(Json.MAX_DEPTH);
        assertTrue(Json.parse(fine) instanceof List<?>);
    }

    @Test
    void writesAndReadsBack() {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("s", "quote \" backslash \\ tab \t nul \u0000 emoji \ud83d\ude00");
        value.put("n", 7);
        value.put("l", 1L << 40);
        value.put("d", 1.5);
        value.put("big", new BigInteger("99999999999999999999"));
        value.put("dec", new BigDecimal("0.1"));
        value.put("b", true);
        value.put("z", null);
        value.put("list", List.of(1, "two"));
        value.put("array", new Object[] {"x", null});
        String text = Json.write(value);
        Map<?, ?> back = (Map<?, ?>) Json.parse(text);
        assertEquals(value.get("s"), back.get("s"));
        assertEquals(7L, back.get("n"));
        assertEquals(1L << 40, back.get("l"));
        assertEquals(1.5, back.get("d"));
        assertEquals(value.get("big"), back.get("big"));
        assertEquals(0.1, back.get("dec"));
        assertTrue(back.containsKey("z"));
        assertNull(back.get("z"));
        List<Object> array = new ArrayList<>();
        array.add("x");
        array.add(null);
        assertEquals(array, back.get("array"));
    }

    @Test
    void refusesWhatJsonCannotCarry() {
        assertThrows(IllegalArgumentException.class, () -> Json.write(Double.NaN));
        assertThrows(IllegalArgumentException.class, () -> Json.write(Double.POSITIVE_INFINITY));
        assertThrows(IllegalArgumentException.class, () -> Json.write(Float.NEGATIVE_INFINITY));
        assertThrows(IllegalArgumentException.class, () -> Json.write("lone \ud800 surrogate"));
        assertThrows(IllegalArgumentException.class, () -> Json.write("\udc00"));
        assertThrows(IllegalArgumentException.class, () -> Json.write(new Object()));
        assertThrows(IllegalArgumentException.class, () -> Json.write(Map.of(1, "x")));
        assertThrows(IllegalArgumentException.class, () -> Json.write(new java.util.concurrent.atomic.AtomicLong(1)));
    }

    @Test
    void refusesACycle() {
        Map<String, Object> loop = new HashMap<>();
        loop.put("self", loop);
        assertThrows(IllegalArgumentException.class, () -> Json.write(loop));
    }
}
