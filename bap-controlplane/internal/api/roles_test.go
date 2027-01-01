package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/types"
	"bap-layers"
)

// rolesServer has two Enclaves, each with its own administrator and viewer groups.
func rolesServer(t *testing.T) (*Server, string, string) {
	t.Helper()
	s, _ := newSettingsServer(t, t.TempDir())
	s.SetOIDCConfig(types.OIDCConfig{IssuerURL: "https://idp.example.test", ClientID: "bap"})
	ids := []string{}
	for _, name := range []string{"payments", "trading"} {
		id := newEnclave(t, s, name)
		if code, body := adminCall(s, http.MethodPost, "/api/v1/tenancy/enclaves/admins",
			map[string]any{"enclave": name, "admin_groups": []string{name + "-admins"}, "viewer_groups": []string{name + "-auditors"}}); code != http.StatusOK {
			t.Fatalf("admins of %s: %d %s", name, code, body)
		}
		ids = append(ids, id)
	}
	return s, ids[0], ids[1]
}

func cookieFor(s *Server, role string, groups ...string) map[string]string {
	v := s.seal("admin-session", adminSession{Email: "pat@example.test", Role: role, Groups: groups, Exp: time.Now().Add(time.Hour).Unix()})
	return map[string]string{"Cookie": adminSessionCookie + "=" + v}
}

func as(s *Server, who map[string]string, method, path string, body any) (int, string) {
	w := call(s, method, path, body, who)
	return w.Code, w.Body.String()
}

func edit(node, control string, level any) map[string]any {
	return map[string]any{"node": node, "set": map[string]any{control: level}}
}

func TestAnEnclaveAdminEditsOnlyTheirOwnEnclave(t *testing.T) {
	s, payments, trading := rolesServer(t)
	admin := cookieFor(s, roleEnclave, "payments-admins")
	const layer = "/api/v1/tenancy/layer"

	if code, body := as(s, admin, "POST", layer, edit("payments", layers.ControlGitPush, "passkey")); code != http.StatusOK {
		t.Fatalf("own enclave: %d %s", code, body)
	}
	if l, _ := s.tenancy.Layer(payments); l.Set[layers.ControlGitPush] != layers.Passkey {
		t.Fatalf("%+v", l)
	}
	code, body := as(s, admin, "POST", layer, edit("payments", layers.ControlGitPush, "allow"))
	if code != http.StatusBadRequest || !strings.Contains(body, layers.ControlGitPush) || !strings.Contains(body, "locked") {
		t.Fatalf("loosening a locked rule: %d %s", code, body)
	}
	for _, node := range []string{"trading", trading, "realm", s.tenancy.Realm().ID} {
		if code, body := as(s, admin, "POST", layer, edit(node, layers.ControlGitPush, "deny")); code != http.StatusForbidden {
			t.Errorf("edited %s: %d %s", node, code, body)
		}
	}
	if code, _ := as(s, admin, "GET", layer+"?node=trading", nil); code != http.StatusForbidden {
		t.Errorf("read another enclave: %d", code)
	}
	for _, node := range []string{"payments", "realm"} { // their limits
		if code, body := as(s, admin, "GET", layer+"?node="+node, nil); code != http.StatusOK {
			t.Errorf("read %s: %d %s", node, code, body)
		}
	}
	if code, body := as(s, admin, "GET", "/api/v1/tenancy", nil); code != http.StatusOK || !strings.Contains(body, payments) || strings.Contains(body, trading) {
		t.Fatalf("list: %d %s", code, body)
	}
	if code, body := as(s, admin, "GET", "/admin/me", nil); code != http.StatusOK || !strings.Contains(body, `"enclave-admin"`) || !strings.Contains(body, payments) {
		t.Fatalf("me: %d %s", code, body)
	}

	// Cedar is not evaluated from layers, so it cannot be written as though it were.
	if code, body := as(s, admin, "POST", layer, map[string]any{"node": "payments", "cedar_forbid": "forbid(principal, action, resource);"}); code != http.StatusBadRequest {
		t.Errorf("cedar: %d %s", code, body)
	}

	// Unmapping the group ends the role at once.
	if code, body := adminCall(s, "POST", "/api/v1/tenancy/enclaves/admins", map[string]any{"enclave": "payments"}); code != http.StatusOK {
		t.Fatalf("unmap: %d %s", code, body)
	}
	if code, _ := as(s, admin, "POST", layer, edit("payments", layers.ControlGitPush, "deny")); code == http.StatusOK {
		t.Fatal("still an enclave admin")
	}
}

// An Enclave admin may tighten the kill switch and sensitive paths; only a Realm admin may loosen them.
func TestOnlyARealmAdminLoosensAnEnclavesSwitchAndPaths(t *testing.T) {
	s, payments, _ := rolesServer(t)
	admin := cookieFor(s, roleEnclave, "payments-admins")
	post := func(who map[string]string, field string, value any) (int, string) {
		return as(s, who, "POST", "/api/v1/tenancy/layer", map[string]any{"node": "payments", field: value})
	}

	for _, tighten := range []struct {
		field string
		value any
	}{
		{"kill_switch", true},
		{"sensitive_paths", []string{"deploy/**"}},
		{"sensitive_paths", []string{"deploy/**", "secrets/**"}},
	} {
		if code, body := post(admin, tighten.field, tighten.value); code != http.StatusOK {
			t.Fatalf("tightening %s: %d %s", tighten.field, code, body)
		}
	}

	before, _ := s.tenancy.Layer(payments)
	for _, loosen := range []struct {
		field string
		value any
	}{
		{"kill_switch", false},
		{"sensitive_paths", []string{}},
		{"sensitive_paths", []string{"deploy/**", "other/**"}},
	} {
		code, body := post(admin, loosen.field, loosen.value)
		if code != http.StatusBadRequest || !strings.Contains(body, loosen.field) || !strings.Contains(body, "Realm admin") {
			t.Errorf("loosening %s to %v: %d %s", loosen.field, loosen.value, code, body)
		}
	}
	if after, _ := s.tenancy.Layer(payments); after.Version != before.Version {
		t.Errorf("a refused edit changed the layer: %+v", after)
	}

	boss := cookieFor(s, roleAdmin)
	for field, value := range map[string]any{"kill_switch": false, "sensitive_paths": []string{}} {
		if code, body := post(boss, field, value); code != http.StatusOK {
			t.Errorf("realm admin loosening %s: %d %s", field, code, body)
		}
	}
}

func TestViewersOnlyRead(t *testing.T) {
	s, _, _ := rolesServer(t)
	const layer = "/api/v1/tenancy/layer"
	for name, who := range map[string]map[string]string{
		"enclave viewer": cookieFor(s, roleEnclave, "payments-auditors"),
		"realm viewer":   cookieFor(s, roleViewer),
	} {
		if code, body := as(s, who, "GET", layer+"?node=payments", nil); code != http.StatusOK {
			t.Errorf("%s reading: %d %s", name, code, body)
		}
		if code, body := as(s, who, "POST", layer, edit("payments", layers.ControlGitPush, "deny")); code != http.StatusForbidden {
			t.Errorf("%s writing: %d %s", name, code, body)
		}
	}
	if code, _ := as(s, cookieFor(s, roleEnclave, "nobody"), "GET", "/api/v1/tenancy", nil); code == http.StatusOK {
		t.Error("someone with no role read the tree")
	}
}

func TestOnlyARealmAdminChangesTheRealm(t *testing.T) {
	s, payments, _ := rolesServer(t)
	rules := map[string]any{"node": "realm", "rules": map[string]any{layers.ControlInstallers: map[string]any{"level": "passkey"}}}
	exception := map[string]any{"control": layers.ControlInstallers, "target": "payments", "level": "typed", "reason": "vendor upgrade", "hours": 4}
	others := []map[string]string{cookieFor(s, roleEnclave, "payments-admins"), cookieFor(s, roleViewer)}
	for _, who := range others {
		for path, body := range map[string]any{"/api/v1/tenancy/layer": rules, "/api/v1/tenancy/exceptions": exception,
			"/api/v1/tenancy/exceptions/revoke": map[string]any{"id": "x"}, "/api/v1/tenancy/enclaves/admins": map[string]any{"enclave": "payments"}} {
			if code, _ := as(s, who, "POST", path, body); code != http.StatusUnauthorized && code != http.StatusForbidden {
				t.Errorf("%s: %d", path, code)
			}
		}
	}
	if code, body := adminCall(s, "POST", "/api/v1/tenancy/layer", rules); code != http.StatusOK {
		t.Fatalf("rules: %d %s", code, body)
	}
	boss := cookieFor(s, roleAdmin)
	code, body := as(s, boss, "POST", "/api/v1/tenancy/exceptions", exception)
	var made struct {
		ID string `json:"id"`
	}
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &made) != nil || made.ID == "" {
		t.Fatalf("exception: %d %s", code, body)
	}
	realm, _ := s.tenancy.Layer(s.tenancy.Realm().ID)
	x := realm.Exceptions[0]
	if x.Target != payments || x.GrantedBy != "pat@example.test" || x.ExpiresAt.Sub(x.GrantedAt) != 4*time.Hour {
		t.Fatalf("%+v", x)
	}
	// Another Enclave's administrator does not see why this one has an exception.
	if _, body := as(s, cookieFor(s, roleEnclave, "trading-admins"), "GET", "/api/v1/tenancy/layer?node=realm", nil); strings.Contains(body, "vendor upgrade") {
		t.Errorf("saw another enclave's exception: %s", body)
	}
	if code, body := as(s, boss, "POST", "/api/v1/tenancy/exceptions/revoke", map[string]any{"id": made.ID}); code != http.StatusOK {
		t.Fatalf("revoke: %d %s", code, body)
	}
}

func TestEnclaveAdministratorsSignInByGroup(t *testing.T) {
	var nonce string
	idp := fakeIdP(t, &nonce, []string{"staff", "payments-admins"})
	s, _, _ := rolesServer(t)
	s.SetOIDCConfig(types.OIDCConfig{IssuerURL: idp.URL, ClientID: "bap"})
	away := serve(s, "GET", "/admin/signin", nil, nil)
	if away.Code != 302 {
		t.Fatalf("signin: %d %s", away.Code, away.Body)
	}
	to, _ := url.Parse(away.Header().Get("Location"))
	nonce = to.Query().Get("nonce")
	back := serve(s, "GET", "/admin/callback?code=x&state="+url.QueryEscape(to.Query().Get("state")), nil, away.Result().Cookies()[0])
	for _, c := range back.Result().Cookies() {
		if c.Name == adminSessionCookie {
			if w := serve(s, "GET", "/admin/me", nil, c); !strings.Contains(w.Body.String(), `"enclave-admin"`) {
				t.Fatalf("me: %d %s", w.Code, w.Body)
			}
			return
		}
	}
	t.Fatalf("no session: %d %s", back.Code, back.Body)
}

// routes lists every pattern the server's source registers.
func routes(t *testing.T) []string {
	t.Helper()
	named := map[string]string{"authorityStatsPath": authorityStatsPath, "envoyCheckPath": envoyCheckPath,
		"passkeyRequestsPath": passkeyRequestsPath, "passkeyLinkPath": passkeyLinkPath, "passkeyEnrollPage": passkeyEnrollPage,
		"auditExportPath": auditExportPath, "setupPath": setupPath}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	// Match method calls, not the routeMux interface declaration.
	registration := regexp.MustCompile(`\.HandleFunc\(([^,]+),`)
	var out []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range registration.FindAllStringSubmatch(string(src), -1) {
			name, suffix, _ := strings.Cut(m[1], "+")
			path, ok := named[name]
			if literal, err := strconv.Unquote(name); err == nil {
				path, ok = literal, true
			}
			if name == "path" { // static dashboard redirects
				continue
			}
			if !ok {
				t.Fatalf("%s registers %s, which this test cannot resolve", f, m[1])
			}
			if s, err := strconv.Unquote(suffix); err == nil {
				path += s
			}
			out = append(out, path)
		}
	}
	// Include paths registered through loops and Handle as well as source-only routes.
	s := setupTestServer()
	m := &accessInventory{http.NewServeMux(), make(map[string]bool)}
	s.mux = m
	s.registerRoutes()
	for path := range m.seen {
		out = append(out, path)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// An Enclave session is worth no more than no session anywhere but on the Enclave-scoped routes.
func TestEveryOtherRouteNeedsARealmRole(t *testing.T) {
	scoped := []string{"/admin/me", "/api/v1/tenancy", "/api/v1/tenancy/layer", "/api/v1/tenancy/what-if"}
	anonymous, _, _ := rolesServer(t)
	signedIn, _, _ := rolesServer(t)
	all := routes(t)
	if len(all) < 100 {
		t.Fatalf("found only %d routes", len(all))
	}
	for _, path := range all {
		if slices.Contains(scoped, path) {
			continue
		}
		for _, method := range []string{"GET", "POST"} {
			want := call(anonymous, method, path, nil, nil).Code
			got := call(signedIn, method, path, nil, cookieFor(signedIn, roleEnclave, "payments-admins", "trading-admins")).Code
			if got != want {
				t.Errorf("%s %s: %d with an enclave session, %d without", method, path, got, want)
			}
		}
	}
}
