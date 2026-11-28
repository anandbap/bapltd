package fakemodel

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const (
	callPrefix = "toolu_bap_"
	maxSteps   = 20
)

// Step is one tool call that the fake model asks the agent to make.
type Step struct {
	Tool  string         `json:"tool"`
	Input map[string]any `json:"input"`
}

// ParseScript reads a JSON array of steps.
func ParseScript(data []byte) ([]Step, error) {
	var steps []Step
	if err := json.Unmarshal(data, &steps); err != nil {
		return nil, fmt.Errorf("script is not a JSON array of steps: %w", err)
	}
	if len(steps) == 0 || len(steps) > maxSteps {
		return nil, fmt.Errorf("script needs 1 to %d steps, got %d", maxSteps, len(steps))
	}
	for i, step := range steps {
		if step.Tool == "" || step.Input == nil {
			return nil, fmt.Errorf("script step %d needs a tool name and an input object", i+1)
		}
	}
	return steps, nil
}

// ToolResult is what the agent reported for a call this model asked for.
type ToolResult struct {
	Step    int    `json:"step"`
	Tool    string `json:"tool"`
	IsError bool   `json:"is_error"`
	Text    string `json:"text"`
}

// toolResults returns the results in the conversation that answer this script's own calls, by step
// number. Everything else in the messages is left unread.
func (h *Handler) toolResults(messages []json.RawMessage) []ToolResult {
	var found []ToolResult
	for _, raw := range messages {
		var m struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(raw, &m) != nil || m.Role != "user" {
			continue
		}
		var blocks []struct {
			Type      string          `json:"type"`
			ToolUseID string          `json:"tool_use_id"`
			IsError   bool            `json:"is_error"`
			Content   json.RawMessage `json:"content"`
		}
		if json.Unmarshal(m.Content, &blocks) != nil {
			continue // plain text content
		}
		for _, block := range blocks {
			number, ok := strings.CutPrefix(block.ToolUseID, callPrefix)
			step, err := strconv.Atoi(number)
			if block.Type != "tool_result" || !ok || err != nil || step < 1 || step > len(h.script) {
				continue
			}
			found = append(found, ToolResult{Step: step, Tool: h.script[step-1].Tool, IsError: block.IsError, Text: bound(resultText(block.Content))})
		}
	}
	return found
}

// resultText reads a tool result, which is either a string or a list of content blocks.
func resultText(content json.RawMessage) string {
	var text string
	if json.Unmarshal(content, &text) == nil {
		return text
	}
	var blocks []struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(content, &blocks)
	var parts []string
	for _, block := range blocks {
		if block.Text != "" {
			parts = append(parts, block.Text)
		}
	}
	return strings.Join(parts, "\n")
}

// nextCall picks the first step that has no result yet and whose tool the request declares. It returns
// the step number, or zero when there is nothing left to ask for.
func (h *Handler) nextCall(declared []string, results []ToolResult) int {
	answered := map[int]bool{}
	for _, r := range results {
		answered[r.Step] = true
	}
	offered := map[string]bool{}
	for _, name := range declared {
		offered[name] = true
	}
	for i, step := range h.script {
		if offered[step.Tool] && !answered[i+1] {
			return i + 1
		}
	}
	return 0
}
