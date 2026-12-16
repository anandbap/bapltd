package cmd

// `bapedge agent --confine`: inside the sandbox, the agent may start only its own runtime and bapedge.
// This file holds the decision about which paths stay readable; the Linux file applies it.

import (
	"path"
	"sort"
)

// programDirs hold installed programs. A confined agent can list them but not read the files in them,
// so a program cannot be loaded by handing its path to something that is allowed to run.
var programDirs = map[string]bool{
	"/bin": true, "/sbin": true,
	"/usr/bin": true, "/usr/sbin": true, "/usr/libexec": true,
	"/usr/local/bin": true, "/usr/local/sbin": true,
}

// confinedReadRoots returns the paths whose files a confined agent may read: everything except
// programDirs. Landlock rules only add access, so a directory that contains an excluded one is
// replaced by its other entries. list returns the names in a directory, leaving out symbolic links.
func confinedReadRoots(list func(dir string) ([]string, error)) ([]string, error) {
	split := map[string]bool{"/": true, "/usr": true, "/usr/local": true}
	var out []string
	var walk func(dir string) error
	walk = func(dir string) error {
		names, err := list(dir)
		if err != nil {
			return err
		}
		for _, name := range names {
			p := path.Join(dir, name)
			switch {
			case programDirs[p]:
			case split[p]:
				if err := walk(p); err != nil {
					return err
				}
			default:
				out = append(out, p)
			}
		}
		return nil
	}
	if err := walk("/"); err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}
