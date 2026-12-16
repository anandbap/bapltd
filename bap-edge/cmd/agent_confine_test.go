package cmd

import (
	"errors"
	"reflect"
	"testing"
)

func TestConfinedReadRootsLeaveOutProgramDirectories(t *testing.T) {
	tree := map[string][]string{
		"/":          {"bin", "etc", "proc", "sbin", "tmp", "usr", "work"},
		"/usr":       {"bin", "include", "lib", "libexec", "local", "sbin", "share"},
		"/usr/local": {"bin", "lib", "sbin"},
	}
	got, err := confinedReadRoots(func(dir string) ([]string, error) { return tree[dir], nil })
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/etc", "/proc", "/tmp", "/usr/include", "/usr/lib", "/usr/local/lib", "/usr/share", "/work"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestConfinedReadRootsFailClosed(t *testing.T) {
	_, err := confinedReadRoots(func(string) ([]string, error) { return nil, errors.New("unreadable") })
	if err == nil {
		t.Fatal("a directory that cannot be listed must stop the agent from starting")
	}
}
