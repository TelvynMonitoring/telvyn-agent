package main

import (
	"fmt"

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
