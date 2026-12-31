package main

import (
	"strings"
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

func TestScaGate(t *testing.T) {
	cases := []struct {
		name        string
		resp        scan.SCAResponse
		failOn      string
		wantBlocked bool
		wantProblem bool
	}{
		{"sem --fail-on nunca barra", scan.SCAResponse{NewBySeverity: map[string]int{"critical": 3}}, "none", false, false},
		{"vazio equivale a none", scan.SCAResponse{NewBySeverity: map[string]int{"critical": 3}}, "", false, false},
		{"novo crítico com --fail-on high barra", scan.SCAResponse{NewBySeverity: map[string]int{"critical": 1}}, "high", true, false},
		{"novo médio com --fail-on high passa", scan.SCAResponse{NewBySeverity: map[string]int{"medium": 4}}, "high", false, false},
		{"sem severidade nunca barra", scan.SCAResponse{NewBySeverity: map[string]int{"unknown": 9}}, "low", false, false},
		{"nada novo passa mesmo com críticas antigas", scan.SCAResponse{Findings: 12, NewBySeverity: map[string]int{}}, "critical", false, false},
		{"servidor antigo sem o campo não pode passar em silêncio", scan.SCAResponse{Findings: 12, New: 5}, "high", false, true},
		{"servidor antigo sem o campo é ok quando o gate está desligado", scan.SCAResponse{New: 5}, "none", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			blocked, problem := scaGate(c.resp, c.failOn)
			if blocked != c.wantBlocked || (problem != "") != c.wantProblem {
				t.Fatalf("blocked=%v problem=%q, quer blocked=%v problem=%v", blocked, problem, c.wantBlocked, c.wantProblem)
			}
		})
	}
}

func TestScaSummary(t *testing.T) {
	got := scaSummary(scan.SCAResponse{Findings: 88, New: 2, Fixed: 1, Reopened: 3})
	if want := "Telvyn: 88 falhas conhecidas nas dependências (2 novas, 1 corrigidas, 3 reabertas)"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	dup := scaSummary(scan.SCAResponse{Duplicate: true})
	if !strings.Contains(dup, "já tinha sido enviado") || strings.Contains(dup, "0 falhas") {
		t.Fatalf("envio duplicado não pode parecer repositório limpo: %q", dup)
	}
}
