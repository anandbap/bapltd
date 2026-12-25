package main

import (
	"strings"
	"testing"
)

func TestRouteTableShowsWhereHandlerTimeWent(t *testing.T) {
	got := routeTable([]stage{{Label: "busy", Lock: map[string]int64{"batches": 1, "requests": 4, "handlers_ns": 8e6,
		"db_statements": 12, "db_ns": 4e6, "route_n:/quick": 3, "route_ns:/quick": 2e6, "route_n:/slow": 1, "route_ns:/slow": 6e6}}})
	for _, want := range []string{
		"| busy | database | 3.0 statements a request | 1.00 ms a request | 50% |",
		"| busy | /slow | 1 | 6.00 ms | 75% |\n| busy | /quick | 3 | 0.67 ms | 25% |",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}
