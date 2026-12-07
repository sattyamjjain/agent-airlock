//go:build unix

package airlock_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	airlock "github.com/sattyamjjain/agent-airlock/clients/go"
)

// The shared door vectors (conformance/door_vectors/v1): every CVE fixture call, sent
// through this client to a real airlock serve over both transports, must get the verdict
// the Python suite asserts.

type vectorFile struct {
	Configurations []struct {
		ID      string          `json:"id"`
		Policy  json.RawMessage `json:"policy"`
		Vectors []struct {
			ID      string          `json:"id"`
			Request json.RawMessage `json:"request"`
			Expect  map[string]any  `json:"expect"`
		} `json:"vectors"`
	} `json:"configurations"`
}

func vectorsDir() string {
	return filepath.Join(repoRoot, "conformance", "door_vectors", "v1")
}

// typedRequest decodes a vector's request into the client's own type, refusing a field
// the type does not carry, and checks that nothing is lost on the way back to JSON.
func typedRequest(t *testing.T, raw json.RawMessage) airlock.CheckRequest {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	var request airlock.CheckRequest
	if err := dec.Decode(&request); err != nil {
		t.Fatalf("the vector's request does not fit CheckRequest: %v", err)
	}
	back, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if want, got := withoutNulls(t, raw), withoutNulls(t, back); !reflect.DeepEqual(want, got) {
		t.Fatalf("the request changed on its way through CheckRequest:\n%s\n%s", raw, back)
	}
	return request
}

// withoutNulls decodes JSON and drops object members that are null or empty objects,
// which the client omits and the server reads as absent.
func withoutNulls(t *testing.T, raw []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		t.Fatal(err)
	}
	var walk func(any) any
	walk = func(v any) any {
		switch v := v.(type) {
		case map[string]any:
			out := map[string]any{}
			for key, item := range v {
				if item == nil {
					continue
				}
				if inner, ok := item.(map[string]any); ok && len(inner) == 0 {
					continue
				}
				out[key] = walk(item)
			}
			return out
		case []any:
			out := make([]any, len(v))
			for i, item := range v {
				out[i] = walk(item)
			}
			return out
		}
		return v
	}
	return walk(value)
}

func TestDoorVectors(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(vectorsDir(), "cve_*.json"))
	if err != nil || len(paths) < 10 {
		t.Fatalf("the door vectors are not there: %v %d", err, len(paths))
	}
	sort.Strings(paths)
	var index struct {
		Total int64 `json:"total"`
	}
	data, err := os.ReadFile(filepath.Join(vectorsDir(), "index.json"))
	if err != nil || json.Unmarshal(data, &index) != nil || index.Total < 100 {
		t.Fatalf("index.json cannot be read: %v", err)
	}
	var checked [2]atomic.Int64
	t.Run("all", func(t *testing.T) {
		for _, path := range paths {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var file vectorFile
			if err := json.Unmarshal(data, &file); err != nil {
				t.Fatal(err)
			}
			name := strings.TrimSuffix(filepath.Base(path), ".json")
			for _, configuration := range file.Configurations {
				for transport, tcp := range []bool{true, false} {
					label := map[bool]string{true: "tcp", false: "unix"}[tcp]
					t.Run(label+"/"+name+"/"+configuration.ID, func(t *testing.T) {
						t.Parallel()
						var policy any
						if err := json.Unmarshal(configuration.Policy, &policy); err != nil {
							t.Fatal(err)
						}
						s := serve(t, policy, tcp)
						client := airlock.New(airlock.Options{URL: s.URL, TokenFile: s.TokenFile})
						var failures []string
						for _, vector := range configuration.Vectors {
							verdict := client.Check(context.Background(), typedRequest(t, vector.Request))
							checked[transport].Add(1)
							for key, want := range vector.Expect {
								var got any
								switch key {
								case "decision":
									got = string(verdict.Decision)
								case "block_reason":
									if verdict.BlockReason != "" {
										got = verdict.BlockReason
									}
								default:
									failures = append(failures, vector.ID+": an expectation this test does not read: "+key)
									continue
								}
								if got != want {
									failures = append(failures, vector.ID+": "+key+" got "+
										jsonText(got)+", want "+jsonText(want)+" ("+verdict.Reason+")")
								}
							}
						}
						if len(failures) > 0 {
							t.Fatal(strings.Join(failures, "\n"))
						}
					})
				}
			}
		}
	})
	for transport := range checked {
		if got := checked[transport].Load(); got != index.Total {
			t.Errorf("transport %d checked %d vectors, index.json lists %d", transport, got, index.Total)
		}
	}
}

func jsonText(value any) string {
	text, _ := json.Marshal(value)
	return string(text)
}
