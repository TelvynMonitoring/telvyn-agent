package scan

import "regexp"

// Severity usa as mesmas palavras do backend (critical, high, medium, low, info).
type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

// SecuritySeverity é o valor numérico do SARIF (security-severity) que o Telvyn converte de volta em severidade.
func (s Severity) SecuritySeverity() string {
	switch s {
	case Critical:
		return "9.5"
	case High:
		return "8.0"
	case Medium:
		return "5.5"
	case Low:
		return "3.0"
	default:
		return "0.0"
	}
}

// Rank ordena as severidades para o gate (--fail-on).
func (s Severity) Rank() int {
	switch s {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	default:
		return 0
	}
}

// Rule é uma regra de detecção por padrão em uma linha. Regras próprias do Telvyn, embutidas no binário.
// Não há análise de fluxo de dados: a regra aponta o padrão perigoso, não prova que o valor vem do usuário.
type Rule struct {
	ID       string
	Message  string
	Severity Severity
	CWE      string // vazio para segredo
	Secret   bool
	Exts     []string // extensões onde vale; vazio = qualquer arquivo de texto
	Pattern  *regexp.Regexp
}

func re(pattern string) *regexp.Regexp { return regexp.MustCompile(pattern) }

var (
	javaExts   = []string{".java", ".kt", ".kts"}
	jsExts     = []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
	pythonExts = []string{".py"}
)

// Rules é o conjunto embutido. Cada ID é estável: mudar o ID cria achados "novos" para os clientes.
var Rules = []Rule{
	// --- segredos (qualquer arquivo) ---
	{ID: "telvyn.secret.aws-access-key", Message: "Chave de acesso da AWS", Severity: High, Secret: true, Pattern: re(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{ID: "telvyn.secret.github-token", Message: "Token do GitHub", Severity: High, Secret: true, Pattern: re(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`)},
	{ID: "telvyn.secret.private-key", Message: "Chave privada", Severity: Critical, Secret: true, Pattern: re(`-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY( BLOCK)?-----`)},
	{ID: "telvyn.secret.slack-token", Message: "Token do Slack", Severity: High, Secret: true, Pattern: re(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{ID: "telvyn.secret.google-api-key", Message: "Chave de API do Google", Severity: Medium, Secret: true, Pattern: re(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{ID: "telvyn.secret.telvyn-ingest-token", Message: "Token de ingest do Telvyn", Severity: High, Secret: true, Pattern: re(`\biwI_[A-Za-z0-9_\-]{20,}`)},
	{ID: "telvyn.secret.hardcoded-credential", Message: "Senha ou segredo escrito no código", Severity: Medium, Secret: true,
		Pattern: re(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'][^"'\s]{8,}["']`)},

	// --- Java / Kotlin ---
	{ID: "telvyn.java.sql-injection", Message: "Consulta SQL montada por concatenação de texto", Severity: High, CWE: "CWE-89", Exts: javaExts,
		Pattern: re(`(executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery)\s*\(\s*"[^"]*"\s*\+`)},
	{ID: "telvyn.java.command-injection", Message: "Execução de comando do sistema com texto concatenado", Severity: High, CWE: "CWE-78", Exts: javaExts,
		Pattern: re(`Runtime\.getRuntime\(\)\.exec\s*\([^)]*\+`)},
	{ID: "telvyn.java.unsafe-deserialization", Message: "Desserialização de objeto Java sem filtro", Severity: High, CWE: "CWE-502", Exts: javaExts,
		Pattern: re(`new\s+ObjectInputStream\s*\(`)},
	{ID: "telvyn.java.weak-hash", Message: "Hash fraco (MD5 ou SHA-1)", Severity: Medium, CWE: "CWE-327", Exts: javaExts,
		Pattern: re(`MessageDigest\.getInstance\s*\(\s*"(MD5|SHA-?1)"`)},
	{ID: "telvyn.java.trust-all-certs", Message: "Validação de certificado desligada", Severity: High, CWE: "CWE-295", Exts: javaExts,
		Pattern: re(`(ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|TrustAllStrategy)`)},

	// --- JavaScript / TypeScript ---
	{ID: "telvyn.js.eval", Message: "Uso de eval ou new Function", Severity: High, CWE: "CWE-95", Exts: jsExts,
		Pattern: re(`(^|[^.\w])eval\s*\(|new\s+Function\s*\(`)},
	{ID: "telvyn.js.inner-html", Message: "innerHTML ou outerHTML recebe valor dinâmico", Severity: High, CWE: "CWE-79", Exts: jsExts,
		Pattern: re(`\.(innerHTML|outerHTML)\s*=\s*[^"'\x60;\s]`)},
	{ID: "telvyn.js.document-write", Message: "document.write com valor dinâmico", Severity: Medium, CWE: "CWE-79", Exts: jsExts,
		Pattern: re(`document\.write(ln)?\s*\(\s*[^"'\x60)]`)},
	{ID: "telvyn.js.react-dangerous-html", Message: "dangerouslySetInnerHTML: o HTML precisa ser sanitizado", Severity: Medium, CWE: "CWE-79", Exts: jsExts,
		Pattern: re(`dangerouslySetInnerHTML`)},
	{ID: "telvyn.js.command-injection", Message: "Execução de comando com texto montado", Severity: High, CWE: "CWE-78", Exts: jsExts,
		Pattern: re(`\b(exec|execSync)\s*\(\s*(\x60[^\x60]*\$\{|"[^"]*"\s*\+|'[^']*'\s*\+)`)},
	{ID: "telvyn.js.weak-hash", Message: "Hash fraco (MD5 ou SHA-1)", Severity: Medium, CWE: "CWE-327", Exts: jsExts,
		Pattern: re(`createHash\s*\(\s*["'](md5|sha1)["']`)},
	{ID: "telvyn.js.tls-verify-off", Message: "Validação de certificado TLS desligada", Severity: High, CWE: "CWE-295", Exts: jsExts,
		Pattern: re(`rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0`)},

	// --- Python ---
	{ID: "telvyn.python.eval", Message: "Uso de eval ou exec", Severity: High, CWE: "CWE-95", Exts: pythonExts,
		Pattern: re(`(^|[^.\w])(eval|exec)\s*\(`)},
	{ID: "telvyn.python.shell-true", Message: "subprocess com shell=True", Severity: High, CWE: "CWE-78", Exts: pythonExts,
		Pattern: re(`subprocess\.\w+\(.*shell\s*=\s*True`)},
	{ID: "telvyn.python.pickle", Message: "Desserialização com pickle", Severity: High, CWE: "CWE-502", Exts: pythonExts,
		Pattern: re(`\bpickle\.loads?\s*\(`)},
	{ID: "telvyn.python.yaml-load", Message: "yaml.load sem SafeLoader", Severity: Medium, CWE: "CWE-502", Exts: pythonExts,
		Pattern: re(`\byaml\.load\s*\([^)]*\)`)},
	{ID: "telvyn.python.sql-injection", Message: "Consulta SQL montada por formatação de texto", Severity: High, CWE: "CWE-89", Exts: pythonExts,
		Pattern: re(`\.execute\s*\(\s*(f["']|["'][^"']*["']\s*(%|\+|\.format))`)},
	{ID: "telvyn.python.weak-hash", Message: "Hash fraco (MD5 ou SHA-1)", Severity: Medium, CWE: "CWE-327", Exts: pythonExts,
		Pattern: re(`hashlib\.(md5|sha1)\s*\(`)},
	{ID: "telvyn.python.verify-false", Message: "Validação de certificado TLS desligada", Severity: High, CWE: "CWE-295", Exts: pythonExts,
		Pattern: re(`verify\s*=\s*False`)},
}
