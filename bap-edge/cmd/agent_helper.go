package cmd

// With --confine, the agent cannot start installed programs itself. A helper, started in the sandbox
// before the agent is confined, takes its requests: it asks the launcher whether the program may run,
// and runs it confined to that one program. This file is the portable part.

import (
	"errors"
	"fmt"
	"path"
)

type helperRequest struct {
	Argv []string `json:"argv"`
	Dir  string   `json:"dir"`
}

type helperReply struct {
	Code  int    `json:"code"`
	Error string `json:"error,omitempty"`
}

// systemProgramDirs is where the helper looks for programs. It does not use a PATH from anyone.
var systemProgramDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// resolveSystemProgram turns what the agent asked for into an installed program. It returns the name the
// launcher is asked about and the file that will run, so the two always refer to the same program.
func resolveSystemProgram(asked string, isProgram func(string) bool) (name, file string, err error) {
	if asked == "" {
		return "", "", errors.New("no program was named")
	}
	name = path.Base(asked)
	if name == "." || name == ".." || name == "/" {
		return "", "", fmt.Errorf("%q is not a program name", asked)
	}
	for _, dir := range systemProgramDirs {
		candidate := path.Join(dir, name)
		if asked != name && asked != candidate {
			continue
		}
		if isProgram(candidate) {
			return name, candidate, nil
		}
	}
	if asked != name {
		return "", "", fmt.Errorf("%s is not an installed program. With --confine, BAP runs installed programs only", asked)
	}
	return "", "", fmt.Errorf("%s: command not found", asked)
}

// runForAgent decides about one request and, if it is allowed, runs it.
func runForAgent(req helperRequest, isProgram func(string) bool,
	ask func(argv []string, dir string) error, run func(file string, args []string) (int, error)) helperReply {
	if len(req.Argv) == 0 {
		return helperReply{Code: 126, Error: "no program was named"}
	}
	name, file, err := resolveSystemProgram(req.Argv[0], isProgram)
	if err != nil {
		return helperReply{Code: 127, Error: err.Error()}
	}
	args := req.Argv[1:]
	if err := ask(append([]string{name}, args...), req.Dir); err != nil {
		return helperReply{Code: 126, Error: err.Error()}
	}
	code, err := run(file, args)
	if err != nil {
		return helperReply{Code: 126, Error: err.Error()}
	}
	return helperReply{Code: code}
}
