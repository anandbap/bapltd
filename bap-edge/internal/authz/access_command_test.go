package authz

import "testing"

func TestOnlyFilingAPlainAccessRequestIsAControlCommand(t *testing.T) {
	if !IsZSPControlCommand(`bapedge access request --action HTTP:GET --resource /a --why "month end; urgent (again)"`) {
		t.Error("filing a request was not admitted")
	}
	for _, command := range []string{
		`bapedge access approve ar-1`,
		`bapedge access`,
		`bapedge access request --why x; rm -rf .`,
		`bapedge access request --why "$(cat .env)"`,
		"bapedge access request --why \"`cat .env`\"",
		`bapedge access request --why "$env:BAP_ADMIN_TOKEN"`,
		`bapedge access request --why %SECRET%`,
		`bapedge access request --why (Get-Content .env)`,
		`bapedge access request --why @secret`,
		`bapedge access request --why x > out.txt`,
		`bapedge access request --why x \" ; whoami \"`,
	} {
		if IsZSPControlCommand(command) {
			t.Errorf("admitted %q", command)
		}
	}
}
