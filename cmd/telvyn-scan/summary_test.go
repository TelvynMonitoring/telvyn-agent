package main

import (
	"testing"

	"github.com/telvynmonitoring/telvyn-agent/internal/scan"
)

func TestSastSummary(t *testing.T) {
	cases := []struct {
		name string
		resp scan.SASTResponse
		want string
	}{
		{"só criados", scan.SASTResponse{New: 6, Fixed: 0, Reopened: 0}, "Telvyn: 6 novos, 0 corrigidos, 0 reabertos na branch main"},
		{"um reaberto não é contado também como novo", scan.SASTResponse{New: 1, Fixed: 0, Reopened: 1}, "Telvyn: 0 novos, 0 corrigidos, 1 reabertos na branch main"},
		{"criados e reabertos juntos", scan.SASTResponse{New: 5, Fixed: 2, Reopened: 2}, "Telvyn: 3 novos, 2 corrigidos, 2 reabertos na branch main"},
		{"nunca fica negativo se o servidor mandar menos que os reabertos", scan.SASTResponse{New: 0, Fixed: 0, Reopened: 1}, "Telvyn: 0 novos, 0 corrigidos, 1 reabertos na branch main"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := sastSummary(c.resp, "main"); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}
