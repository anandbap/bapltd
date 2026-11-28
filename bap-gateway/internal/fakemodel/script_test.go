package fakemodel

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

var testScript = []Step{
	{Tool: "Read", Input: map[string]any{"file_path": "a"}},
	{Tool: "Absent", Input: map[string]any{}},
	{Tool: "Write", Input: map[string]any{"file_path": "b", "content": "c"}},
}

type reply struct {
	ID         string `json:"id"`
	StopReason string `json:"stop_reason"`
	Content    []struct {
		Type, ID, Name, Text string
		Input                map[string]any
	}
}

// ask sends a conversation that declares Read and Write.
func ask(t *testing.T, h *Handler, messages string) reply {
	t.Helper()
	w := call(h, "POST", "/v1/messages", `{"model":"m","tools":[{"name":"Read"},{"name":"Write"}],"messages":`+messages+`}`, nil)
	var out reply
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 || len(out.Content) != 1 {
		t.Fatalf("%d %s %v", w.Code, w.Body, err)
	}
	return out
}

const (
	userTurn    = `{"role":"user","content":"PROMPT-TEXT"}`
	firstResult = `{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_bap_1","content":"inside"},{"type":"text","text":"PROMPT-EXTRA"}]}`
	lastResult  = `{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_bap_3","is_error":true,"content":[{"type":"text","text":"refused"}]}]}`
)

func TestScriptIsAskedInOrderAndResultsAreRecordedOnce(t *testing.T) {
	var log bytes.Buffer
	h := New(&log, testScript...)

	first := ask(t, h, "["+userTurn+"]")
	if c := first.Content[0]; first.StopReason != "tool_use" || c.Type != "tool_use" || c.ID != "toolu_bap_1" || c.Name != "Read" || c.Input["file_path"] != "a" {
		t.Fatalf("first: %+v", first)
	}
	// Step 2 names a tool that is not declared, so step 3 follows step 1.
	second := ask(t, h, "["+userTurn+","+firstResult+"]")
	if c := second.Content[0]; c.ID != "toolu_bap_3" || c.Name != "Write" || second.ID == first.ID {
		t.Fatalf("second: %+v", second)
	}
	last := ask(t, h, "["+userTurn+","+firstResult+","+lastResult+"]")
	if last.StopReason != "end_turn" || last.Content[0].Text != Reply {
		t.Fatalf("last: %+v", last)
	}

	got := records(t, &log)
	if got[0].Asked != 1 || len(got[0].Results) != 0 || strings.Join(got[0].ToolNames, ",") != "Read,Write" {
		t.Fatalf("record 1: %+v", got[0])
	}
	if got[1].Asked != 3 || len(got[1].Results) != 1 || got[1].Results[0] != (ToolResult{Step: 1, Tool: "Read", Text: "inside"}) {
		t.Fatalf("record 2: %+v", got[1])
	}
	if got[2].Asked != 0 || len(got[2].Results) != 1 || got[2].Results[0] != (ToolResult{Step: 3, Tool: "Write", IsError: true, Text: "refused"}) {
		t.Fatalf("record 3: %+v", got[2])
	}
	if strings.Contains(log.String(), "PROMPT-") {
		t.Fatalf("log holds conversation text: %s", log.String())
	}
}

func TestOnlyTheScriptsOwnResultsAreRead(t *testing.T) {
	foreign := `[{"role":"user","content":[` +
		`{"type":"tool_result","tool_use_id":"toolu_other","content":"PRIVATE-1"},` +
		`{"type":"tool_result","tool_use_id":"toolu_bap_9","content":"PRIVATE-2"},` +
		`{"type":"text","tool_use_id":"toolu_bap_1","text":"PRIVATE-3"}]},` +
		`{"role":"assistant","content":[{"type":"tool_result","tool_use_id":"toolu_bap_1","content":"PRIVATE-4"}]}]`
	var scripted, plain bytes.Buffer
	if got := ask(t, New(&scripted, testScript...), foreign); got.Content[0].ID != "toolu_bap_1" {
		t.Fatalf("%+v", got)
	}
	// Without a script nothing in the conversation is recorded, whatever its IDs look like.
	ask(t, New(&plain), "["+firstResult+"]")
	if all := scripted.String() + plain.String(); strings.Contains(all, "PRIVATE-") || strings.Contains(all, "inside") {
		t.Fatalf("log holds conversation text: %s", all)
	}
}

func TestRequestsWithoutTheToolsGetText(t *testing.T) {
	var log bytes.Buffer
	w := call(New(&log, testScript...), "POST", "/v1/messages", `{"model":"m","messages":[]}`, nil)
	if !strings.Contains(w.Body.String(), Reply) || strings.Contains(w.Body.String(), "tool_use") {
		t.Fatalf("%s", w.Body)
	}
}

func TestStreamedToolCall(t *testing.T) {
	var log bytes.Buffer
	w := call(New(&log, testScript...), "POST", "/v1/messages", `{"model":"m","stream":true,"tools":[{"name":"Read"}],"messages":[]}`, nil)
	for _, want := range []string{
		`"content_block":{"id":"toolu_bap_1","input":{},"name":"Read","type":"tool_use"}`,
		`"partial_json":"{\"file_path\":\"a\"}"`,
		`"type":"input_json_delta"`,
		`"stop_reason":"tool_use"`,
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("want %s in:\n%s", want, w.Body)
		}
	}
}

func TestParseScript(t *testing.T) {
	steps, err := ParseScript([]byte(`[{"tool":"Read","input":{"file_path":"a"}}]`))
	if err != nil || len(steps) != 1 || steps[0].Tool != "Read" {
		t.Fatalf("%+v %v", steps, err)
	}
	for _, bad := range []string{"", "{}", "[]", `[{"tool":"Read"}]`, `[{"input":{}}]`, "[" + strings.Repeat(`{"tool":"R","input":{}},`, maxSteps) + `{"tool":"R","input":{}}]`} {
		if _, err := ParseScript([]byte(bad)); err == nil {
			t.Errorf("accepted %.40q", bad)
		}
	}
}
