// telvyn-scan roda no ambiente do cliente (CI ou máquina de desenvolvimento) e envia ao Telvyn SÓ os achados:
// a lista de dependências (sca) ou os achados de código em SARIF (sast). O código-fonte e os valores de segredos
// nunca saem da máquina.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/telvynmonitoring/telvyn-agent/internal/scan"
)

const (
	exitOK       = 0
	exitGate     = 1 // o gate (--fail-on) barrou o build
	exitConfig   = 2 // uso, configuração ou rede
	usageMessage = `telvyn-scan — análise de segurança de código e dependências para o Telvyn

Uso:
  telvyn-scan sca  [--path .] [--repo URL] [--server URL] [--token T] [--fail-on high] [--dry-run]
  telvyn-scan sast [--path .] [--repo URL] [--server URL] [--token T] [--fail-on high] [--output achados.sarif] [--dry-run]
  telvyn-scan version

Variáveis: TELVYN_SERVER, TELVYN_SCAN_TOKEN. Repositório, branch e commit vêm do CI (GitHub Actions, GitLab CI) ou do git.
Para ignorar uma linha no SAST, escreva "telvyn-ignore" num comentário nela.
Códigos de saída: 0 ok, 1 o gate barrou o build, 2 erro de uso, configuração ou rede.
`
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageMessage)
		return exitConfig
	}
	switch args[0] {
	case "version", "--version":
		fmt.Fprintf(stdout, "%s %s\n", scan.ToolName, scan.ToolVersion)
		return exitOK
	case "sca":
		return runSCA(args[1:], stdout, stderr)
	case "sast":
		return runSAST(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usageMessage)
		return exitOK
	}
	fmt.Fprintf(stderr, "comando desconhecido: %q\n\n%s", args[0], usageMessage)
	return exitConfig
}

type common struct {
	path, server, token, repo, branch, commit, scanID string
	partial, dryRun                                   bool
}

func (c *common) register(fs *flag.FlagSet, kind string) {
	fs.StringVar(&c.path, "path", ".", "pasta do repositório a analisar")
	fs.StringVar(&c.server, "server", os.Getenv("TELVYN_SERVER"), "endereço do Telvyn (ou TELVYN_SERVER)")
	fs.StringVar(&c.token, "token", os.Getenv("TELVYN_SCAN_TOKEN"), "token do telvyn-scan (prefira TELVYN_SCAN_TOKEN: a flag aparece na lista de processos)")
	fs.StringVar(&c.repo, "repo", "", "URL https do repositório (padrão: CI ou git remote)")
	fs.StringVar(&c.branch, "branch", "", "branch (padrão: CI ou git)")
	fs.StringVar(&c.commit, "commit", "", "commit (padrão: CI ou git)")
	fs.StringVar(&c.scanID, "scan-id", scan.DefaultScanID(kind), "identificador do scan (reenviar o mesmo não reprocessa)")
	fs.BoolVar(&c.partial, "partial", false, "scan parcial: nunca marca achados como corrigidos")
	fs.BoolVar(&c.dryRun, "dry-run", false, "analisa e mostra o resultado sem enviar ao Telvyn")
}

func runSAST(args []string, stdout, stderr io.Writer) int {
	var c common
	var failOn, output string
	fs := flag.NewFlagSet("sast", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c.register(fs, "sast")
	fs.StringVar(&failOn, "fail-on", "none", "severidade que barra o build quando há achado NOVO: none, low, medium, high ou critical")
	fs.StringVar(&output, "output", "", "grava o SARIF reduzido neste arquivo")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	if !scan.ValidFailOn(failOn) {
		fmt.Fprintln(stderr, "--fail-on aceita none, low, medium, high ou critical")
		return exitConfig
	}

	findings, err := scan.Scan(c.path)
	if err != nil {
		fmt.Fprintf(stderr, "falha ao varrer %s: %v\n", c.path, err)
		return exitConfig
	}
	sarif := scan.SARIF(findings)
	fmt.Fprintf(stdout, "%d achados no código (%s)\n", len(findings), summarize(findings))
	if output != "" {
		if err := writeJSON(output, sarif); err != nil {
			fmt.Fprintf(stderr, "não foi possível gravar %s: %v\n", output, err)
			return exitConfig
		}
		fmt.Fprintf(stdout, "SARIF reduzido gravado em %s\n", output)
	}
	if c.dryRun {
		for _, f := range findings {
			fmt.Fprintf(stdout, "  [%s] %s  %s:%d\n", f.Severity, f.RuleID, f.Path, f.Line)
		}
		return exitOK
	}

	ctx := scan.DetectContext(c.path, scan.Context{Repo: c.repo, Branch: c.branch, Commit: c.commit})
	if ctx.Repo == "" || ctx.Branch == "" {
		fmt.Fprintln(stderr, "não achei o repositório ou a branch: informe --repo e --branch")
		return exitConfig
	}
	client, code := connect(c, "sast", stderr)
	if client == nil {
		return code
	}
	reqCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	resp, err := client.PostSAST(reqCtx, scan.SASTRequest{
		Repo: ctx.Repo, Branch: ctx.Branch, Commit: ctx.Commit, ScanID: c.scanID, Complete: !c.partial, SARIF: sarif,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitConfig
	}
	fmt.Fprintln(stdout, sastSummary(resp, ctx.Branch))
	if scan.ExceedsGate(resp.NewBySeverity, failOn) {
		fmt.Fprintf(stderr, "build barrado: há achado novo com severidade %s ou maior (%s)\n", failOn, countsText(resp.NewBySeverity))
		return exitGate
	}
	return exitOK
}

func runSCA(args []string, stdout, stderr io.Writer) int {
	var c common
	var service, failOn string
	fs := flag.NewFlagSet("sca", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c.register(fs, "sca")
	fs.StringVar(&service, "service", "", "serviço dono do repositório (cruza com as bibliotecas carregadas em produção)")
	fs.StringVar(&failOn, "fail-on", "none", "severidade que barra o build enquanto houver falha ABERTA (sem triagem) em dependência: none, low, medium, high ou critical")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	if !scan.ValidFailOn(failOn) {
		fmt.Fprintln(stderr, "--fail-on aceita none, low, medium, high ou critical")
		return exitConfig
	}
	found, err := scan.ScanDependencies(c.path)
	if err != nil {
		fmt.Fprintf(stderr, "falha ao varrer %s: %v\n", c.path, err)
		return exitConfig
	}
	components := found.Components
	if warning := skippedWarning(found.Skipped, c.dryRun); warning != "" {
		fmt.Fprintln(stderr, warning)
	}
	if len(components) == 0 {
		fmt.Fprintln(stderr, "nenhuma dependência com versão fixa encontrada (veja os arquivos suportados na documentação do telvyn-scan)")
		return exitConfig
	}
	fmt.Fprintf(stdout, "%d dependências encontradas\n", len(components))
	if c.dryRun {
		return exitOK
	}
	ctx := scan.DetectContext(c.path, scan.Context{Repo: c.repo})
	if ctx.Repo == "" {
		fmt.Fprintln(stderr, "não achei o repositório: informe --repo")
		return exitConfig
	}
	client, code := connect(c, "sca", stderr)
	if client == nil {
		return code
	}
	reqCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	resp, err := client.PostSCA(reqCtx, scan.SCARequest{
		Repo: ctx.Repo, ScanID: c.scanID, Complete: !c.partial, Service: service, Commit: ctx.Commit, Components: components,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitConfig
	}
	fmt.Fprintln(stdout, scaSummary(resp))
	if warning := pendingWarning(resp.AdvisoriesPending); warning != "" {
		fmt.Fprintln(stderr, warning)
	}
	explicitFailOn := false
	fs.Visit(func(f *flag.Flag) { explicitFailOn = explicitFailOn || f.Name == "fail-on" })
	failOn, origin := resolveFailOn(explicitFailOn, failOn, resp.Gate)
	if origin != "" && failOn != "none" {
		fmt.Fprintf(stdout, "Telvyn: gate ligado em %s (%s)\n", failOn, origin)
	}
	blocked, problem := scaGate(resp, failOn)
	if problem != "" {
		fmt.Fprintln(stderr, problem)
		return exitConfig
	}
	if blocked {
		fmt.Fprintf(stderr, "build barrado: há falha aberta em dependência com severidade %s ou maior (%s). Atualize a dependência ou faça a triagem no Telvyn\n", failOn, countsText(atOrAbove(resp.OpenBySeverity, failOn)))
		return exitGate
	}
	return exitOK
}

// connect cria o cliente e confere, antes de enviar, se o token pode fazer esta operação: o servidor é quem manda
// no que o CLI faz (capacidades do token cruzadas com o módulo contratado).
func connect(c common, capability string, stderr io.Writer) (*scan.Client, int) {
	client, err := scan.NewClient(c.server, c.token)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return nil, exitConfig
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	caps, err := client.Capabilities(ctx)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return nil, exitConfig
	}
	if !caps.ModuleEnabled {
		fmt.Fprintln(stderr, "o módulo Segurança de aplicações não está ligado para a sua empresa")
		return nil, exitConfig
	}
	if !caps.Has(capability) {
		fmt.Fprintf(stderr, "este token não tem a capacidade %q\n", capability)
		return nil, exitConfig
	}
	return client, exitOK
}

func summarize(findings []scan.Finding) string {
	counts := map[string]int{}
	for _, f := range findings {
		counts[string(f.Severity)]++
	}
	return countsText(counts)
}

func countsText(counts map[string]int) string {
	var parts []string
	for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
		if counts[severity] > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", severity, counts[severity]))
		}
	}
	if len(parts) == 0 {
		return "nenhum"
	}
	return strings.Join(parts, " ")
}

func writeJSON(path string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o644)
}
