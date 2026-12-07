package airlock

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// readStrict refuses what the server's own reader refuses (a key that repeats in one
// object, more than one value) before anything is decoded. encoding/json would keep the
// last of two repeated keys, so {"decision":"deny","decision":"allow"} would read as an
// allow.
func readStrict(data []byte) error {
	type frame struct {
		object  bool
		wantKey bool
		keys    map[string]struct{}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var stack []frame
	values := 0
	done := func() {
		if n := len(stack); n > 0 {
			if stack[n-1].object {
				stack[n-1].wantKey = true
			}
			return
		}
		values++
	}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if values > 0 {
			return errors.New("more than one JSON value")
		}
		if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].wantKey {
			if delim, ok := tok.(json.Delim); ok && delim == '}' {
				stack = stack[:n-1]
				done()
				continue
			}
			key, ok := tok.(string)
			if !ok {
				return errors.New("an object key is not a string")
			}
			if _, seen := stack[n-1].keys[key]; seen {
				return errors.New("a key repeats in one object")
			}
			stack[n-1].keys[key] = struct{}{}
			stack[n-1].wantKey = false
			continue
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, frame{object: true, wantKey: true, keys: map[string]struct{}{}})
		case json.Delim('['):
			stack = append(stack, frame{})
		case json.Delim(']'), json.Delim('}'):
			stack = stack[:len(stack)-1]
			done()
		default:
			done()
		}
	}
	if values != 1 {
		return errors.New("no JSON value")
	}
	return nil
}

// decodeField decodes one field read by exact name. A required field that is null is
// refused: encoding/json would leave the zero value without an error.
func decodeField(fields map[string]json.RawMessage, name string, required bool, into any) error {
	raw, ok := fields[name]
	if !ok {
		if required {
			return fmt.Errorf("%s is missing", name)
		}
		return nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		if required {
			return fmt.Errorf("%s is null", name)
		}
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("%s has the wrong type", name)
	}
	return nil
}

// parseVerdict reads an airlock.verdict/v1 answer. Fields are matched by exact name
// (encoding/json would also match "Decision"), unknown fields are ignored so a later
// minor version can add one, and a verdict that names another schema is refused.
func parseVerdict(data []byte) (Verdict, error) {
	if err := readStrict(data); err != nil {
		return Verdict{}, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil || fields == nil {
		return Verdict{}, errors.New("the answer is not a JSON object")
	}
	var v Verdict
	var decision string
	checks := []error{
		decodeField(fields, "schema", false, &v.Schema),
		decodeField(fields, "request_id", true, &v.RequestID),
		decodeField(fields, "decision", true, &decision),
		decodeField(fields, "input_digest", true, &v.InputDigest),
		decodeField(fields, "reason", false, &v.Reason),
		decodeField(fields, "fix_hints", false, &v.FixHints),
		decodeField(fields, "block_reason", false, &v.BlockReason),
		decodeField(fields, "rule_id", false, &v.RuleID),
		decodeField(fields, "policy_layer", false, &v.PolicyLayer),
		decodeField(fields, "retryable", false, &v.Retryable),
		decodeField(fields, "updated_arguments", false, &v.UpdatedArguments),
		decodeField(fields, "shadow_refusals", false, &v.ShadowRefusals),
		decodeField(fields, "policy_digest", false, &v.PolicyDigest),
	}
	if err := errors.Join(checks...); err != nil {
		return Verdict{}, err
	}
	if v.Schema != "" && v.Schema != VerdictSchema {
		return Verdict{}, fmt.Errorf("the schema is %q, not %s", v.Schema, VerdictSchema)
	}
	switch Decision(decision) {
	case Allow, Deny, Ask:
		v.Decision = Decision(decision)
	default:
		return Verdict{}, errors.New("the decision is not allow, deny or ask")
	}
	return v, nil
}
