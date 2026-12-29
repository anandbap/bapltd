package authz

import "testing"

// localEffect is the code-level limit on automatic grants, whatever the layers say.
func TestOnlyLocalDevelopmentEffectsRideAnAutomaticGrant(t *testing.T) {
	yes := []string{"dev:go:test", "dev:go:build", "dev:test:exec", "fs:file:write", "fs:file:edit", "git:commit:write", "git:branch:write"}
	no := []string{"", "net:egress", "http:get", "http:post", "fs:file:delete", "git:push:write", "git:clean:delete", "dev:package:install",
		"db:query:read", "cli:python:exec", "secret:read", "credential:read", "../etc", "dev:go:test;rm -rf /", "DEV GO TEST", "fs:file:read", "git:status"}
	for _, a := range yes {
		if !localEffect(a) {
			t.Errorf("%q should be a local effect", a)
		}
	}
	for _, a := range no {
		if localEffect(a) {
			t.Errorf("%q must never be a local effect", a)
		}
	}
}
