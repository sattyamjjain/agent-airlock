package airlock_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	airlock "github.com/sattyamjjain/agent-airlock/clients/go"
)

// The hand-written types must match the JSON Schemas the Python package ships
// (src/agent_airlock/schemas/door/v1): a property added, removed or renamed on either
// side fails here.

type jsonSchema struct {
	Properties map[string]struct {
		Const string   `json:"const"`
		Enum  []string `json:"enum"`
		Ref   string   `json:"$ref"`
	} `json:"properties"`
	Required []string              `json:"required"`
	Defs     map[string]jsonSchema `json:"$defs"`
}

func loadSchema(t *testing.T, name string) jsonSchema {
	t.Helper()
	path := filepath.Join("..", "..", "src", "agent_airlock", "schemas", "door", "v1", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the wire schema is not there: %v", err)
	}
	var schema jsonSchema
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	return schema
}

// fields maps each JSON name of a struct to whether it is omitted when empty.
func fields(typ reflect.Type) map[string]bool {
	out := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		tag := typ.Field(i).Tag.Get("json")
		name, options, _ := strings.Cut(tag, ",")
		if name == "" || name == "-" {
			continue
		}
		out[name] = strings.Contains(options, "omitempty")
	}
	return out
}

func sameFields(t *testing.T, label string, typ reflect.Type, schema jsonSchema) {
	t.Helper()
	have := fields(typ)
	var want, got []string
	for name := range schema.Properties {
		want = append(want, name)
	}
	for name := range have {
		got = append(got, name)
	}
	sort.Strings(want)
	sort.Strings(got)
	if !reflect.DeepEqual(want, got) {
		t.Errorf("%s: the schema has %v, the Go type has %v", label, want, got)
	}
	for _, name := range schema.Required {
		if have[name] {
			t.Errorf("%s: %s is required but the Go type omits it when empty", label, name)
		}
	}
}

func TestTheTypesMatchTheWireSchemas(t *testing.T) {
	check := loadSchema(t, "check.schema.json")
	sameFields(t, "CheckRequest", reflect.TypeOf(airlock.CheckRequest{}), check)
	sameFields(t, "CheckTool", reflect.TypeOf(airlock.CheckTool{}), check.Defs["CheckTool"])
	sameFields(t, "CheckContext", reflect.TypeOf(airlock.CheckContext{}), check.Defs["CheckContext"])
	if got := check.Properties["schema"].Const; got != airlock.CheckSchema {
		t.Errorf("the request schema is %q, the client sends %q", got, airlock.CheckSchema)
	}
	if check.Properties["tool"].Ref != "#/$defs/CheckTool" || check.Properties["context"].Ref != "#/$defs/CheckContext" {
		t.Error("the request's nested types moved")
	}

	verdict := loadSchema(t, "verdict.schema.json")
	sameFields(t, "Verdict", reflect.TypeOf(airlock.Verdict{}), verdict)
	if got := verdict.Properties["schema"].Const; got != airlock.VerdictSchema {
		t.Errorf("the verdict schema is %q, the client accepts %q", got, airlock.VerdictSchema)
	}
	decisions := verdict.Properties["decision"].Enum
	sort.Strings(decisions)
	ours := []string{string(airlock.Allow), string(airlock.Ask), string(airlock.Deny)}
	if !reflect.DeepEqual(decisions, ours) {
		t.Errorf("the schema's decisions are %v, the client's %v", decisions, ours)
	}
}

// TestEveryVerdictFieldIsRead sends a verdict with every schema property set and checks
// that every field of Verdict came back set: a field the struct has but the parser does
// not read fails here.
func TestEveryVerdictFieldIsRead(t *testing.T) {
	schema := loadSchema(t, "verdict.schema.json")
	full := map[string]any{}
	for name := range schema.Properties {
		switch name {
		case "schema":
			full[name] = airlock.VerdictSchema
		case "decision":
			full[name] = "deny"
		case "fix_hints":
			full[name] = []string{"x"}
		case "retryable":
			full[name] = true
		case "updated_arguments":
			full[name] = map[string]any{"a": 1}
		case "shadow_refusals":
			full[name] = []map[string]any{{"layer": "2.5"}}
		default:
			full[name] = "set"
		}
	}
	body, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	server, _ := stub(t, http.StatusOK, string(body))
	verdict := airlock.New(airlock.Options{URL: server.URL, Token: "t"}).Check(context.Background(), sample())
	if verdict.RuleID == "client_error" {
		t.Fatalf("refused: %s", verdict.Reason)
	}
	value := reflect.ValueOf(verdict)
	for i := 0; i < value.NumField(); i++ {
		if value.Field(i).IsZero() {
			t.Errorf("Verdict.%s was not read", value.Type().Field(i).Name)
		}
	}
}

// The request size limit is the server's (doors/wire.py MAX_INPUT_BYTES).
func TestTheRequestLimitIsTheServers(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "src", "agent_airlock", "doors", "wire.py"))
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`(?m)^MAX_INPUT_BYTES = ([0-9_]+)$`).FindSubmatch(data)
	if match == nil {
		t.Fatal("MAX_INPUT_BYTES is not in wire.py")
	}
	limit, err := strconv.Atoi(strings.ReplaceAll(string(match[1]), "_", ""))
	if err != nil || limit != airlock.MaxRequestBytes {
		t.Errorf("the server reads %d bytes, the client sends up to %d", limit, airlock.MaxRequestBytes)
	}
}
