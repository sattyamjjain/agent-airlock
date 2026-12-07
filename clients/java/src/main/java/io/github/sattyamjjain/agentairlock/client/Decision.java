package io.github.sattyamjjain.agentairlock.client;

/** A verdict's decision: the {@code decision} enum of {@code airlock.verdict/v1}. */
public enum Decision {
    /** The call may run (with {@link Verdict#updatedArguments()} when that is set). */
    ALLOW("allow"),
    /** The call must not run. */
    DENY("deny"),
    /**
     * The policy escalated the call and every later gate passed: the host should ask the
     * person. A host that cannot ask treats it as a deny.
     */
    ASK("ask");

    private final String wire;

    Decision(String wire) {
        this.wire = wire;
    }

    /** The value on the wire: {@code allow}, {@code deny} or {@code ask}. */
    public String wire() {
        return wire;
    }

    /** The decision named {@code value} on the wire, or null when it names none. */
    static Decision fromWire(Object value) {
        for (Decision decision : values()) {
            if (decision.wire.equals(value)) {
                return decision;
            }
        }
        return null;
    }
}
