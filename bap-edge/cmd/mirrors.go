package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// mirrorEnv writes Maven, npm and pip settings into dir that point at the corporate mirror, and returns
// the environment that selects them. Without a mirror URL it changes nothing.
func mirrorEnv(nexusURL, dir string) ([]string, error) {
	base := strings.TrimRight(strings.TrimSpace(nexusURL), "/")
	if base == "" {
		return nil, nil
	}
	maven, npm, pypi := base+"/repository/maven-public/", base+"/repository/npm-group/", base+"/repository/pypi-group/simple"
	settings, npmrc, pip := filepath.Join(dir, "settings.xml"), filepath.Join(dir, ".npmrc"), filepath.Join(dir, "pip.ini")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	for path, text := range map[string]string{
		settings: fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0">
  <mirrors>
    <mirror>
      <id>bap-corporate-nexus</id>
      <name>Corporate Nexus Repository Mirror</name>
      <url>%s</url>
      <mirrorOf>central,*</mirrorOf>
    </mirror>
  </mirrors>
</settings>
`, maven),
		npmrc: "registry=" + npm + "\nstrict-ssl=true\naudit=false\n",
		// No trusted-host: it would turn off certificate checks for the mirror.
		pip: "[global]\nindex-url = " + pypi + "\ntimeout = 15\n",
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			return nil, err
		}
	}
	return []string{
		"MAVEN_ARGS=-s " + quoteSpaces(settings),
		"M2_SETTINGS_XML=" + settings,
		"NPM_CONFIG_USERCONFIG=" + npmrc,
		"NPM_CONFIG_REGISTRY=" + npm,
		"PIP_CONFIG_FILE=" + pip,
		"PIP_INDEX_URL=" + pypi,
	}, nil
}

// quoteSpaces quotes a path only when it has to: Maven's shell script keeps the quotes as part of the name.
func quoteSpaces(path string) string {
	if strings.ContainsAny(path, " \t") {
		return `"` + path + `"`
	}
	return path
}
