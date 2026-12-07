package io.github.sattyamjjain.agentairlock.client;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@code airlock.verdict/v1}: the decision on one call.
 *
 * <p>{@code reason} and {@code fixHints} are written for the model; {@code ruleId} and
 * {@code policyLayer} are for the operator. When {@code updatedArguments} is set, the call
 * may run only with those arguments.
 *
 * @param schema always {@link #SCHEMA}
 * @param requestId the request's id, or {@code client} for a refusal made here
 * @param decision allow, deny or ask
 * @param reason why, for the model; starts {@code AIRLOCK_BLOCK} on a refusal
 * @param fixHints what the model could change, never null
 * @param blockReason the refusal's kind ({@code path_violation}, ...), or null
 * @param ruleId the rule that decided, for the operator, or null
 * @param policyLayer the layer that decided, for the operator, or null
 * @param retryable whether asking again may help, or null when the server does not say
 * @param updatedArguments the arguments the gates passed on when they differ from the
 *     call's, or null
 * @param shadowRefusals refusals a shadow-mode policy recorded without enforcing, never null
 * @param policyDigest the digest of the policy that decided, or null
 * @param inputDigest the digest of the tool and arguments ({@code ""} for a refusal made here)
 */
public record Verdict(
        String schema,
        String requestId,
        Decision decision,
        String reason,
        List<String> fixHints,
        String blockReason,
        String ruleId,
        String policyLayer,
        Boolean retryable,
        Map<String, Object> updatedArguments,
        List<Map<String, Object>> shadowRefusals,
        String policyDigest,
        String inputDigest) {

    /** The verdict format this client reads. */
    public static final String SCHEMA = "airlock.verdict/v1";

    /** Fills defaults and copies the collections. */
    public Verdict {
        if (schema == null) {
            schema = SCHEMA;
        }
        fixHints = fixHints == null ? List.of() : List.copyOf(fixHints);
        shadowRefusals = shadowRefusals == null ? List.of() : List.copyOf(shadowRefusals);
        updatedArguments = Wire.copy(updatedArguments);
    }

    /** Whether the call may run: the decision is {@link Decision#ALLOW}. */
    public boolean isAllowed() {
        return decision == Decision.ALLOW;
    }

    /**
     * A {@code deny} verdict for a check that could not be made. {@code retryable} is true
     * only where trying again may help (no answer, a timeout, a server error): a refused
     * token or a malformed request fails the same way every time.
     *
     * @param reason what went wrong
     * @param requestId the request's id, or null for {@code client}
     * @param retryable whether asking again may help
     */
    public static Verdict refusal(String reason, String requestId, boolean retryable) {
        String hint = retryable
                ? "The operator can check that airlock serve is running and reachable"
                : "The operator can check the client's configuration (URL, token) and the request";
        return new Verdict(
                SCHEMA,
                requestId == null ? "client" : requestId,
                Decision.DENY,
                "AIRLOCK_BLOCK: " + reason + ", so the call is refused",
                List.of(hint),
                "policy_indeterminate",
                "client_error",
                null,
                retryable,
                null,
                List.of(),
                null,
                "");
    }

    /** The verdict as JSON text (null fields left out). */
    public String toJson() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("schema", schema);
        out.put("request_id", requestId);
        out.put("decision", decision == null ? null : decision.wire());
        Wire.putIfSet(out, "reason", reason);
        out.put("fix_hints", fixHints);
        Wire.putIfSet(out, "block_reason", blockReason);
        Wire.putIfSet(out, "rule_id", ruleId);
        Wire.putIfSet(out, "policy_layer", policyLayer);
        Wire.putIfSet(out, "retryable", retryable);
        Wire.putIfSet(out, "updated_arguments", updatedArguments);
        out.put("shadow_refusals", shadowRefusals);
        Wire.putIfSet(out, "policy_digest", policyDigest);
        out.put("input_digest", inputDigest);
        return Json.write(out);
    }

    /**
     * Reads a verdict strictly: {@code request_id}, {@code decision} and
     * {@code input_digest} must be there, and every field it knows must have its schema's
     * type. A key it does not know is ignored, so a newer server's additions do not break
     * it.
     *
     * @throws IllegalArgumentException when {@code json} is not a verdict
     */
    public static Verdict fromJson(String json) {
        return fromJsonValue(Json.parse(json));
    }

    static Verdict fromJsonValue(Object value) {
        Map<String, Object> map = Wire.object(value, "the verdict");
        Object schema = map.get("schema");
        if (map.containsKey("schema") && !SCHEMA.equals(schema)) {
            throw new Json.JsonException("the verdict's schema is not " + SCHEMA);
        }
        Decision decision = Decision.fromWire(map.get("decision"));
        if (decision == null) {
            throw new Json.JsonException("the verdict's decision is not allow, deny or ask");
        }
        Object retryable = map.get("retryable");
        if (retryable != null && !(retryable instanceof Boolean)) {
            throw new Json.JsonException("retryable is not a boolean");
        }
        return new Verdict(
                SCHEMA,
                Wire.string(map.get("request_id"), "request_id"),
                decision,
                Wire.stringOrNull(map.get("reason"), "reason"),
                map.containsKey("fix_hints") ? Wire.strings(map.get("fix_hints"), "fix_hints") : null,
                Wire.stringOrNull(map.get("block_reason"), "block_reason"),
                Wire.stringOrNull(map.get("rule_id"), "rule_id"),
                Wire.stringOrNull(map.get("policy_layer"), "policy_layer"),
                (Boolean) retryable,
                Wire.objectOrNull(map.get("updated_arguments"), "updated_arguments"),
                map.containsKey("shadow_refusals")
                        ? Wire.objects(map.get("shadow_refusals"), "shadow_refusals")
                        : null,
                Wire.stringOrNull(map.get("policy_digest"), "policy_digest"),
                Wire.string(map.get("input_digest"), "input_digest"));
    }
}
