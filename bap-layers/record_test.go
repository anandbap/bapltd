package layers

import "testing"

func TestRecordCarriesTheWholeDecision(t *testing.T) {
	d := Decision{Level: Deny, Control: ControlGitPush, Node: "e", Version: 7, Source: SourceException, ExceptionID: "exception-7"}
	want := Record{Level: "deny", Control: ControlGitPush, Node: "e", Version: 7, Source: "exception", ExceptionID: "exception-7", Next: d.Next()}
	if got := d.Record(); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
