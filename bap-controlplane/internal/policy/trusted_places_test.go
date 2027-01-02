package policy

import "testing"

func TestUnderTrustedPlace(t *testing.T) {
	places := []string{`C:\Program Files`, "/opt/tools"}
	for path, want := range map[string]bool{
		`C:\Program Files\app\a.exe`: true, `c:\program files\app\a.exe`: true, "/opt/tools/run.py": true,
		`C:\Program Files-evil\a.exe`: false, `C:\Program Files\..\Users\a.exe`: false, `C:\Program Files`: false,
		"/opt/TOOLS/run.py": false, "run.py": false, "": false, `\\server\share\a.exe`: false,
	} {
		if got := UnderTrustedPlace(path, places); got != want {
			t.Errorf("%q: %v", path, got)
		}
	}
	if UnderTrustedPlace("/opt/tools/run.py", []string{"/", "C:\\"}) {
		t.Error("a whole drive counted as a trusted place")
	}
}

func TestTrustedPlacesAreCheckedAndSurviveACheckpoint(t *testing.T) {
	s := NewStore("", "")
	for _, bad := range []string{"/", `C:\`, "relative/path", "/opt/../etc"} {
		if err := s.SetTrustedPlaces([]string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if err := s.SetTrustedPlaces([]string{" /opt/tools ", ""}); err != nil {
		t.Fatal(err)
	}
	raw, err := s.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored := NewStore("", "")
	if err := restored.RestoreCheckpoint(raw); err != nil {
		t.Fatal(err)
	}
	if got := restored.TrustedPlaces(); len(got) != 1 || got[0] != "/opt/tools" {
		t.Fatalf("%v", got)
	}
}
