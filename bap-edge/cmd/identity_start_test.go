package cmd

import "testing"

func TestEvidenceThatIsDroppedRefusesTheLaunch(t *testing.T) {
	if err := requireAttested([]byte(`{"instance_id":"i","assurance":"attested"}`)); err != nil {
		t.Fatal(err)
	}
	for _, reply := range []string{`{"instance_id":"i","assurance":"process"}`, `{"instance_id":"i"}`, "nonsense"} {
		if requireAttested([]byte(reply)) == nil {
			t.Errorf("%s was accepted", reply)
		}
	}
}
