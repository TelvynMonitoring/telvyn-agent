package main

import (
	"fmt"
	"strings"

	"github.com/telvynmonitoring/telvyn-agent/internal/scan"
)

// sastSummary monta a linha de resumo do envio. O servidor devolve `new` somando os criados e os reabertos
// (é o que o gate usa para barrar a volta de uma falha), então, para não contar o mesmo achado nos dois
// grupos, "novos" aqui são só os que apareceram pela primeira vez.
func sastSummary(resp scan.SASTResponse, branch string) string {
	created := resp.New - resp.Reopened
	if created < 0 {
		created = 0
	}
	return fmt.Sprintf("Telvyn: %d novos, %d corrigidos, %d reabertos na branch %s", created, resp.Fixed, resp.Reopened, branch)
}

// scaGate decide se o gate do SCA barra o build: há falha em dependência aberta e sem triagem na severidade do --fail-on ou
// acima, seja nova ou antiga. Reexecutar um build barrado sem corrigir nada continua barrando.
// Se o gate está ligado e o servidor não informa o que está aberto (versão antiga do Telvyn), não dá para decidir: devolve um
// problema em vez de deixar o build passar achando que está protegido.
func scaGate(resp scan.SCAResponse, failOn string) (blocked bool, problem string) {
	if failOn == "" || strings.EqualFold(strings.TrimSpace(failOn), "none") {
		return false, ""
	}
	if resp.OpenBySeverity == nil {
		return false, "o servidor não informou as falhas abertas (versão antiga do Telvyn): atualize o Telvyn ou rode sem --fail-on"
	}
	return scan.ExceedsGate(resp.OpenBySeverity, failOn), ""
}

// scaSummary monta a linha de resumo do envio de dependências. O servidor devolve tudo zerado quando o mesmo scan-id já tinha
// sido processado; mostrar "0 falhas" nesse caso passaria a falsa impressão de que o repositório está limpo.
func scaSummary(resp scan.SCAResponse) string {
	if resp.Duplicate {
		return "Telvyn: este scan-id já tinha sido enviado; nada foi reprocessado (use outro --scan-id para reenviar)"
	}
	return fmt.Sprintf("Telvyn: %d falhas conhecidas nas dependências (%d novas, %d corrigidas, %d reabertas)",
		resp.Findings, resp.New, resp.Fixed, resp.Reopened)
}

// maxSkippedListed limita quantas dependências ignoradas o aviso nomeia; o total sempre aparece.
const maxSkippedListed = 10

// skippedWarning avisa das dependências declaradas que ficaram fora da análise por não terem versão fixa: sem isso o relatório
// parece completo quando não é. Vazio quando nada foi ignorado.
func skippedWarning(skipped []scan.Skipped, listAll bool) string {
	if len(skipped) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "aviso: %d dependências ignoradas por não terem versão fixa (não foram avaliadas):", len(skipped))
	for i, s := range skipped {
		if i == maxSkippedListed && !listAll {
			fmt.Fprintf(&b, "\n  … e mais %d (a lista completa sai com --dry-run)", len(skipped)-maxSkippedListed)
			break
		}
		spec := s.Spec
		if spec != "" {
			spec = " " + spec
		}
		fmt.Fprintf(&b, "\n  %s: %s%s — %s", s.File, s.Name, spec, s.Reason)
	}
	return b.String()
}

// pendingWarning avisa que o servidor não terminou de baixar os avisos de alguns pacotes novos.
func pendingWarning(pending int) string {
	if pending <= 0 {
		return ""
	}
	return fmt.Sprintf("aviso: %d pacotes ainda sem avisos de segurança no Telvyn; rode de novo em alguns minutos para incluí-los", pending)
}

// resolveFailOn decide a severidade do gate: a opção --fail-on, quando foi passada (inclusive "none", que desliga), vale mais que a
// política do Telvyn; sem ela vale a política do repositório, depois a da empresa. Devolve também de onde veio, para dizer ao usuário.
func resolveFailOn(explicit bool, flagValue string, gate *scan.GateInfo) (failOn, origin string) {
	if explicit {
		return flagValue, "--fail-on"
	}
	if gate == nil || !scan.ValidFailOn(gate.FailOn) {
		return "none", ""
	}
	if gate.Source == "repo" {
		return gate.FailOn, "política do repositório"
	}
	return gate.FailOn, "política da empresa"
}

// atOrAbove deixa só as faixas que alcançam o --fail-on, para a mensagem do gate listar o que de fato barrou o build.
func atOrAbove(counts map[string]int, failOn string) map[string]int {
	threshold := scan.Severity(strings.ToLower(strings.TrimSpace(failOn))).Rank()
	out := map[string]int{}
	for severity, n := range counts {
		if n > 0 && scan.Severity(severity).Rank() >= threshold {
			out[severity] = n
		}
	}
	return out
}
