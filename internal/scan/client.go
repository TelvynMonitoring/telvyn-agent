package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxResponseBytes = 1 << 20

// Client fala com o ingest do Telvyn usando o token do CLI (kind=scan). O token nunca é impresso nem gravado.
type Client struct {
	server string
	token  string
	http   *http.Client
}

// NewClient recusa servidor sem TLS (o token iria em texto puro), exceto localhost para desenvolvimento.
func NewClient(server, token string) (*Client, error) {
	if token == "" {
		return nil, fmt.Errorf("token ausente: use --token ou TELVYN_SCAN_TOKEN")
	}
	u, err := url.Parse(strings.TrimRight(server, "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("servidor inválido: use --server ou TELVYN_SERVER (ex.: https://telvyn.exemplo.com)")
	}
	host := u.Hostname()
	local := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return nil, fmt.Errorf("o servidor precisa usar https (http só vale para localhost)")
	}
	return &Client{server: u.String(), token: token, http: noRedirectClient()}, nil
}

// noRedirectClient não segue redirecionamento: um servidor que redireciona de https para http (ou para outro endereço)
// faria o token seguir junto. O ingest do Telvyn não redireciona, então um 3xx é tratado como erro.
func noRedirectClient() *http.Client {
	return &http.Client{
		Timeout:       60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Capabilities é o que este token pode fazer agora: as capacidades do token já cruzadas com o módulo contratado.
type Capabilities struct {
	Capabilities  []string `json:"capabilities"`
	ModuleEnabled bool     `json:"module_enabled"`
}

func (c Capabilities) Has(name string) bool {
	for _, item := range c.Capabilities {
		if item == name {
			return true
		}
	}
	return false
}

func (c *Client) Capabilities(ctx context.Context) (Capabilities, error) {
	var out Capabilities
	err := c.do(ctx, http.MethodGet, "/api/ingest/v1/scan/capabilities", nil, &out)
	return out, err
}

// SASTRequest é o corpo de POST /api/ingest/v1/sast/scan.
type SASTRequest struct {
	Repo     string         `json:"repo"`
	Branch   string         `json:"branch"`
	Commit   string         `json:"commit,omitempty"`
	ScanID   string         `json:"scan_id"`
	Complete bool           `json:"complete"`
	SARIF    map[string]any `json:"sarif"`
}

// SASTResponse traz o que é NOVO na branch: é a base do gate.
type SASTResponse struct {
	Total         int            `json:"total"`
	New           int            `json:"new"`
	Fixed         int            `json:"fixed"`
	Reopened      int            `json:"reopened"`
	NewBySeverity map[string]int `json:"new_by_severity"`
	Duplicate     bool           `json:"duplicate"`
}

func (c *Client) PostSAST(ctx context.Context, req SASTRequest) (SASTResponse, error) {
	var out SASTResponse
	err := c.do(ctx, http.MethodPost, "/api/ingest/v1/sast/scan", req, &out)
	return out, err
}

// SCARequest é o corpo de POST /api/ingest/v1/sca/repo.
type SCARequest struct {
	Repo       string      `json:"repo"`
	ScanID     string      `json:"scan_id"`
	Complete   bool        `json:"complete"`
	Service    string      `json:"service,omitempty"`
	Commit     string      `json:"commit,omitempty"`
	Components []Component `json:"components"`
}

// SCAResponse: NewBySeverity é o que apareceu ou voltou neste scan; OpenBySeverity é tudo o que está aberto e sem triagem no
// repositório (base do gate). OpenBySeverity é nil quando o servidor é antigo e não informa; um mapa vazio significa "nada aberto".
type SCAResponse struct {
	Components     int            `json:"components"`
	Findings       int            `json:"findings"`
	New            int            `json:"new"`
	Fixed          int            `json:"fixed"`
	Reopened       int            `json:"reopened"`
	NewBySeverity  map[string]int `json:"new_by_severity"`
	OpenBySeverity map[string]int `json:"open_by_severity"`
	Duplicate      bool           `json:"duplicate"`
	// AdvisoriesPending: pacotes inéditos cujos avisos o servidor não conseguiu baixar a tempo; as falhas deles só aparecem no próximo scan.
	AdvisoriesPending int `json:"advisories_pending"`
	// Gate é a política do Telvyn para este repositório; nulo quando nenhuma foi definida (ou o servidor é antigo).
	Gate *GateInfo `json:"gate"`
}

// GateInfo é a severidade que o Telvyn define para barrar o build deste repositório e de onde ela veio ("repo" ou "company").
type GateInfo struct {
	FailOn string `json:"fail_on"`
	Source string `json:"source"`
}

func (c *Client) PostSCA(ctx context.Context, req SCARequest) (SCAResponse, error) {
	var out SCAResponse
	err := c.do(ctx, http.MethodPost, "/api/ingest/v1/sca/repo", req, &out)
	return out, err
}

// ExceedsGate diz se o que é novo na branch alcança a severidade do --fail-on. "" ou "none" nunca barra.
func ExceedsGate(newBySeverity map[string]int, failOn string) bool {
	threshold := Severity(strings.ToLower(strings.TrimSpace(failOn)))
	if threshold == "" || threshold == "none" {
		return false
	}
	for severity, count := range newBySeverity {
		if count > 0 && Severity(severity).Rank() >= threshold.Rank() {
			return true
		}
	}
	return false
}

// ValidFailOn aceita none, low, medium, high e critical.
func ValidFailOn(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "none", "low", "medium", "high", "critical":
		return true
	}
	return false
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.server+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("não foi possível falar com o Telvyn: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s", describe(resp.StatusCode, raw))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("resposta inesperada do Telvyn")
		}
	}
	return nil
}

func describe(status int, raw []byte) string {
	var payload struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(raw, &payload)
	switch status {
	case http.StatusUnauthorized:
		return "token recusado (401): confira o token do telvyn-scan"
	case http.StatusForbidden:
		if strings.Contains(payload.Error, "module disabled") {
			return "o módulo Segurança de aplicações não está ligado para a sua empresa (403)"
		}
		return "sem permissão (403): " + payload.Error
	case http.StatusTooManyRequests:
		return "limite de envios atingido (429): tente de novo em instantes"
	}
	if payload.Error != "" {
		return fmt.Sprintf("o Telvyn recusou o envio (%d): %s", status, payload.Error)
	}
	return fmt.Sprintf("o Telvyn respondeu %d", status)
}
