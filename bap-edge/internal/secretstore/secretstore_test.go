package secretstore

import (
	"errors"
	"testing"
)

type fake struct {
	name      string
	available bool
	readOnly  bool
	failSet   bool
	data      map[string]string
}

func newFake(name string) *fake { return &fake{name: name, available: true, data: map[string]string{}} }

func (f *fake) Name() string    { return f.name }
func (f *fake) Available() bool { return f.available }
func (f *fake) Get(s, a string) (string, error) {
	if v, ok := f.data[s+"/"+a]; ok {
		return v, nil
	}
	return "", ErrNotFound
}
func (f *fake) Set(s, a, v string) error {
	if f.readOnly {
		return ErrReadOnly
	}
	if f.failSet {
		return errors.New("locked")
	}
	f.data[s+"/"+a] = v
	return nil
}
func (f *fake) Delete(s, a string) error {
	if f.readOnly {
		return ErrReadOnly
	}
	delete(f.data, s+"/"+a)
	return nil
}

func TestGetTakesTheFirstBackendThatHasIt(t *testing.T) {
	a, b := newFake("os"), newFake("other")
	a.data["svc/acct"], b.data["svc/acct"] = "from-os", "from-other"
	v, from, err := New(a, b).Get("svc", "acct")
	if err != nil || v != "from-os" || from != "os" {
		t.Fatalf("%q from %q, %v", v, from, err)
	}
	delete(a.data, "svc/acct")
	if v, from, _ = New(a, b).Get("svc", "acct"); v != "from-other" || from != "other" {
		t.Fatalf("did not fall through: %q from %q", v, from)
	}
}

func TestAnUnavailableBackendIsSkippedNotFatal(t *testing.T) {
	down, up := newFake("down"), newFake("up")
	down.available = false
	down.data["svc/acct"] = "must-not-be-read"
	up.data["svc/acct"] = "ok"
	v, from, err := New(down, up).Get("svc", "acct")
	if err != nil || v != "ok" || from != "up" {
		t.Fatalf("%q from %q, %v", v, from, err)
	}
	if _, err := New(down).Set("svc", "acct", "x"); !errors.Is(err, ErrNoStore) {
		t.Fatalf("a store with nothing available must say so, got %v", err)
	}
}

func TestSetUsesTheFirstBackendThatAccepts(t *testing.T) {
	locked, ro, good := newFake("locked"), newFake("env"), newFake("good")
	locked.failSet, ro.readOnly = true, true
	name, err := New(locked, ro, good).Set("svc", "acct", "secret")
	if err != nil || name != "good" || good.data["svc/acct"] != "secret" {
		t.Fatalf("stored in %q, %v", name, err)
	}
	if len(locked.data) != 0 {
		t.Fatal("a failed backend kept data")
	}
}

func TestSetReportsWhyNothingWorked(t *testing.T) {
	locked := newFake("vault")
	locked.failSet = true
	_, err := New(locked).Set("svc", "acct", "x")
	if !errors.Is(err, ErrNoStore) || err.Error() == ErrNoStore.Error() {
		t.Fatalf("want ErrNoStore with the reason, got %v", err)
	}
}

func TestDeleteReachesEveryBackend(t *testing.T) {
	a, b := newFake("a"), newFake("b")
	a.data["s/a"], b.data["s/a"] = "1", "2"
	if err := New(a, b, Env{}).Delete("s", "a"); err != nil {
		t.Fatal(err)
	}
	if len(a.data)+len(b.data) != 0 {
		t.Fatal("a copy was left behind")
	}
}

func TestEnvironmentBackendReadsAndNeverWrites(t *testing.T) {
	t.Setenv(EnvName("bap-edge", "proof-key"), "  abc123  ")
	v, from, err := New(Env{}).Get("bap-edge", "proof-key")
	if err != nil || v != "abc123" || from != "environment variable" {
		t.Fatalf("%q from %q, %v", v, from, err)
	}
	if _, err := New(Env{}).Set("bap-edge", "proof-key", "x"); !errors.Is(err, ErrNoStore) {
		t.Fatalf("env must not store: %v", err)
	}
	if EnvName("bap-edge", "proof-key") != "BAP_SECRET_BAP_EDGE_PROOF_KEY" {
		t.Fatalf("variable name: %s", EnvName("bap-edge", "proof-key"))
	}
}

// A backend that goes through a command line must refuse anything that could change the command.
func TestCommandLineBackendsRefuseUnsafeInput(t *testing.T) {
	bad := []string{"a b", "a\nb", `a"b`, "a;b", "a`b", "$(x)", "", "a'b"}
	for _, v := range bad {
		if err := checkSafe("svc", "acct", v); err == nil && v != "" {
			t.Errorf("value %q was allowed", v)
		}
		if err := checkSafe(v, "acct", ""); err == nil {
			t.Errorf("service %q was allowed", v)
		}
	}
	if err := checkSafe("bap-edge", "proof-key", "AbC+/=_-.:@09"); err != nil {
		t.Fatalf("a normal value was refused: %v", err)
	}
}

func TestDescribeListsTheOrder(t *testing.T) {
	a, b := newFake("one"), newFake("two")
	b.available = false
	got := New(a, b).Describe()
	if len(got) != 2 || got[0].Name != "one" || !got[0].Available || got[1].Available {
		t.Fatalf("%+v", got)
	}
}
