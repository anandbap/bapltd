package dashboardui

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"bap-controlplane/pkg/version"
)

//go:embed web
var assets embed.FS

// AssetsFS returns the embedded web assets filesystem.
func AssetsFS() fs.FS {
	web, _ := fs.Sub(assets, "web")
	return web
}

// VersionHandler reports the build version and git commit for the dashboard UI.
func VersionHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"version":     version.Version,
		"git_commit":  version.GitCommit,
		"environment": version.Environment,
	})
}

// Handler serves the dashboard and forwards API requests over the transport
// configured by the dashboard process. The browser never connects directly to
// the control plane, keeping TLS trust and optional client authentication in
// the server-to-server hop.
func Handler(controlPlane *url.URL, transport http.RoundTripper, allowRemoteAdmin bool) http.Handler {
	proxy := httputil.NewSingleHostReverseProxy(controlPlane)
	proxy.Transport = transport
	originalDirector := proxy.Director
	proxy.Director = func(r *http.Request) {
		originalDirector(r)
		asked := r.Host
		r.Host = controlPlane.Host
		// Only this dashboard's own pages may pass as the control plane's. Any other origin is forwarded
		// as it came, for the control plane to refuse. r.Host is still the address the browser asked.
		if origin := r.Header.Get("Origin"); origin == "https://"+asked || r.TLS == nil && origin == "http://"+asked {
			r.Header.Set("Origin", controlPlane.Scheme+"://"+controlPlane.Host)
		}
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(w, "control plane unavailable", http.StatusBadGateway)
	}

	web, _ := fs.Sub(assets, "web")
	files := http.StripPrefix("/dashboard/", http.FileServer(http.FS(web)))
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/dashboard/", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		target := "/dashboard/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
	})

	// There is one console. Its old addresses, and the old separate pages, lead to it.
	for path, target := range map[string]string{
		"/dashboard/v2": "/dashboard/", "/dashboard/v2/": "/dashboard/",
		"/dashboard/v3": "/dashboard/", "/dashboard/v3/": "/dashboard/",
		"/dashboard/v4": "/dashboard/", "/dashboard/v4/": "/dashboard/",
		"/agents": "/dashboard/#agents", "/write-approvals": "/dashboard/#inbox",
	} {
		mux.Handle(path, http.RedirectHandler(target, http.StatusFound))
	}
	// The retired v1 addresses land on the console too.
	for _, path := range []string{"/dashboard/v1", "/dashboard/v1/", "/dashboard/legacy", "/dashboard/legacy/"} {
		mux.Handle(path, http.RedirectHandler("/dashboard/", http.StatusTemporaryRedirect))
	}

	mux.HandleFunc("/dashboard/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dashboard/" {
			page, err := fs.ReadFile(web, "v4.html")
			if err != nil {
				http.Error(w, "console unavailable", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(page)
			return
		}
		files.ServeHTTP(w, r)
	})

	// BAP-210: Consolidate the CIO Cockpit - redirect legacy inspector routes
	redirectCockpit := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/dashboard/", http.StatusFound)
	}
	mux.HandleFunc("/inspector", redirectCockpit)
	mux.HandleFunc("/inspector.html", redirectCockpit)
	mux.HandleFunc("/inspector_v2", redirectCockpit)
	mux.HandleFunc("/inspector_v2.html", redirectCockpit)
	mux.HandleFunc("/dashboard-config", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"control_plane_url": controlPlane.String()})
	})
	guarded := func(w http.ResponseWriter, r *http.Request) {
		if !allowRemoteAdmin && isAdminPath(r.URL.Path) && !isLoopback(r.RemoteAddr) {
			http.Error(w, "remote administrative dashboard access is disabled", http.StatusForbidden)
			return
		}
		proxy.ServeHTTP(w, r)
	}
	mux.HandleFunc("/api/", guarded)
	// A sign-in made at the control plane is a cookie for the host, so this port receives it too.
	mux.HandleFunc("/admin/me", guarded)
	mux.HandleFunc("/admin/signout", guarded)
	// The console loads the roles screens' script from the control plane.
	mux.Handle("/agents/app.js", proxy)
	mux.HandleFunc("/dashboard-version", VersionHandler)
	mux.HandleFunc("/dashboard-health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"bapdashboard"}`))
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		if strings.HasPrefix(r.URL.Path, "/inspector") {
			w.Header().Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://www.gstatic.com; style-src 'self' 'unsafe-inline'; connect-src 'self' *; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		} else {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; connect-src 'self' *; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		}
		mux.ServeHTTP(w, r)
	})
}

func isAdminPath(path string) bool {
	return path == "/admin/me" || path == "/api/v1/tenancy" || strings.HasPrefix(path, "/api/v1/tenancy/") ||
		strings.HasPrefix(path, "/api/v1/control/") ||
		strings.HasPrefix(path, "/api/v1/admin/") ||
		strings.HasPrefix(path, "/api/v1/setup/") ||
		path == "/api/v1/policy/history" || path == "/api/v1/policy/restore" ||
		path == "/api/v1/sessions/reset" ||
		path == "/api/v1/sessions/revoke" ||
		path == "/api/v1/agents/pre-register" ||
		path == "/api/v1/agents/revoke" ||
		path == "/api/v1/apps/revoke" ||
		path == "/api/v1/escalation/resolve" ||
		path == "/api/v1/escalation/requests" ||
		path == "/api/v1/policies/cedar/deploy" ||
		path == "/api/v1/policies/cedar/simulate" ||
		strings.HasPrefix(path, "/api/v1/demo/")
}

func isLoopback(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
