package main

// The few fields of a call that the control plane compares with a rule (backlog B19). The body is
// read strictly and rebuilt from what was read, so the backend cannot see a different amount or
// record from the one that was checked.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
)

// readCallFields returns the named fields as a JSON object and the body to forward. A field that is
// missing is left out; the control plane refuses the call. The request body is left as it was.
func readCallFields(r *http.Request, names []string) (string, []byte, error) {
	if r.Header.Get("Content-Encoding") != "" {
		return "", nil, errors.New("compressed requests are not accepted for this operation")
	}
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" {
		return "", nil, errors.New("this operation takes application/json only")
	}
	if r.Body == nil {
		return "", nil, errors.New("this operation needs a JSON body")
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxDigestBody+1))
	if err != nil {
		return "", nil, errors.New("the body could not be read")
	}
	r.Body = replayedBody{io.MultiReader(bytes.NewReader(raw), r.Body), r.Body}
	if len(raw) > maxDigestBody {
		return "", nil, errors.New("request body is too large")
	}
	body, err := parseFlatObject(raw)
	if err != nil {
		return "", nil, err
	}
	fields := map[string]any{}
	for _, name := range names {
		if v, ok := body[name]; ok {
			fields[name] = v
		}
	}
	shown, err := json.Marshal(fields)
	if err != nil {
		return "", nil, err
	}
	rebuilt, err := json.Marshal(body)
	if err != nil {
		return "", nil, err
	}
	return string(shown), rebuilt, nil
}

// parseFlatObject reads one JSON object, refusing a top-level key that appears twice in any case.
func parseFlatObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("body is not a JSON object")
	}
	out, seen := map[string]any{}, map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, errors.New("body is not JSON")
		}
		key, _ := t.(string)
		if folded := strings.ToLower(strings.ToUpper(key)); seen[folded] {
			return nil, fmt.Errorf("body holds %q twice", key)
		} else {
			seen[folded] = true
		}
		var value any
		if err := dec.Decode(&value); err != nil {
			return nil, errors.New("body is not JSON")
		}
		out[key] = value
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, errors.New("body is not JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("body holds more than one value")
	}
	return out, nil
}
