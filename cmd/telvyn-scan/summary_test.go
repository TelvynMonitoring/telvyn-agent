package main

import (
	"fmt"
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
		{"sem --fail-on nunca barra", scan.SCAResponse{OpenBySeverity: map[string]int{"critical": 3}}, "none", false, false},
		{"vazio equivale a none", scan.SCAResponse{OpenBySeverity: map[string]int{"critical": 3}}, "", false, false},
		{"crítica aberta com --fail-on high barra", scan.SCAResponse{OpenBySeverity: map[string]int{"critical": 1}}, "high", true, false},
		{"barra mesmo sem nada novo: o que já estava aberto conta", scan.SCAResponse{New: 0, NewBySeverity: map[string]int{}, OpenBySeverity: map[string]int{"high": 2}}, "high", true, false},
		{"só média aberta com --fail-on high passa", scan.SCAResponse{OpenBySeverity: map[string]int{"medium": 4}}, "high", false, false},
		{"sem severidade nunca barra", scan.SCAResponse{OpenBySeverity: map[string]int{"unknown": 9}}, "low", false, false},
		{"nada aberto passa", scan.SCAResponse{OpenBySeverity: map[string]int{}}, "low", false, false},
		{"servidor antigo sem o campo não pode passar em silêncio", scan.SCAResponse{Findings: 12, New: 5, NewBySeverity: map[string]int{"high": 1}}, "high", false, true},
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

func TestAtOrAboveListsOnlyWhatReachedTheThreshold(t *testing.T) {
	got := atOrAbove(map[string]int{"critical": 2, "high": 1, "medium": 5, "low": 7, "unknown": 3}, "high")
	if len(got) != 2 || got["critical"] != 2 || got["high"] != 1 {
		t.Fatalf("got %v", got)
	}
}

func TestSkippedWarning(t *testing.T) {
	if skippedWarning(nil, false) != "" {
		t.Fatal("sem ignoradas não avisa")
	}
	few := skippedWarning([]scan.Skipped{{File: "package.json", Name: "a", Spec: "^1.0", Reason: "versão não fixa (faixa ou tag)"}}, false)
	for _, want := range []string{"1 dependências ignoradas", "package.json: a ^1.0 — versão não fixa"} {
		if !strings.Contains(few, want) {
			t.Fatalf("faltou %q em %q", want, few)
		}
	}
	var many []scan.Skipped
	for i := 0; i < 13; i++ {
		many = append(many, scan.Skipped{File: "f", Name: fmt.Sprintf("p%d", i), Reason: "x"})
	}
	text := skippedWarning(many, false)
	if !strings.Contains(text, "13 dependências ignoradas") || !strings.Contains(text, "e mais 3") || strings.Contains(text, "p10") {
		t.Fatalf("lista deve ter 10 nomes e o total: %q", text)
	}
}

func TestSkippedWarningDryRunListsEverything(t *testing.T) {
	var many []scan.Skipped
	for i := 0; i < 13; i++ {
		many = append(many, scan.Skipped{File: "f", Name: fmt.Sprintf("p%d", i), Reason: "x"})
	}
	text := skippedWarning(many, true)
	if !strings.Contains(text, "p12") || strings.Contains(text, "e mais") {
		t.Fatalf("--dry-run lista tudo: %q", text)
	}
}

func TestPendingWarning(t *testing.T) {
	if pendingWarning(0) != "" || !strings.Contains(pendingWarning(3), "3 pacotes") {
		t.Fatal("aviso só quando há pendência")
	}
}

func TestResolveFailOn(t *testing.T) {
	repoGate := &scan.GateInfo{FailOn: "high", Source: "repo"}
	companyGate := &scan.GateInfo{FailOn: "critical", Source: "company"}
	cases := []struct {
		name       string
		explicit   bool
		flag       string
		gate       *scan.GateInfo
		wantFailOn string
		wantOrigin string
	}{
		{"a opção do comando manda mesmo com política", true, "low", repoGate, "low", "--fail-on"},
		{"--fail-on none explícito desliga o gate", true, "none", repoGate, "none", "--fail-on"},
		{"sem opção vale a política do repositório", false, "none", repoGate, "high", "política do repositório"},
		{"sem opção vale a política da empresa", false, "none", companyGate, "critical", "política da empresa"},
		{"sem opção e sem política não barra", false, "none", nil, "none", ""},
		{"política com valor desconhecido é ignorada", false, "none", &scan.GateInfo{FailOn: "urgent", Source: "repo"}, "none", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			failOn, origin := resolveFailOn(tc.explicit, tc.flag, tc.gate)
			if failOn != tc.wantFailOn || origin != tc.wantOrigin {
				t.Fatalf("got (%q, %q), want (%q, %q)", failOn, origin, tc.wantFailOn, tc.wantOrigin)
			}
		})
	}
}
