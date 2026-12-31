package scan

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxFileBytes   = 1 << 20 // arquivos maiores que 1 MiB são ignorados (bundles, dumps)
	maxLineBytes   = 1 << 16
	ignoreMarker   = "telvyn-ignore"
	snippetHashKey = "telvynSnippetHash/v1"
)

// skipDirs nunca entram na varredura: dependências, build e controle de versão.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "target": true, "dist": true, "build": true,
	".gradle": true, ".idea": true, ".venv": true, "venv": true, "__pycache__": true, ".next": true,
}

// Finding é o que sai do scan. Não carrega trecho de código nem o valor do segredo: só a regra, o local e um hash
// do trecho normalizado (estável quando a linha muda de posição).
type Finding struct {
	RuleID      string
	Message     string
	Severity    Severity
	CWE         string
	Secret      bool
	Path        string // relativo à raiz do scan, com "/"
	Line        int
	SnippetHash string
}

// Scan percorre root e aplica as regras embutidas. O resultado é ordenado (arquivo, linha, regra) para ser reproduzível.
func Scan(root string) ([]Finding, error) {
	var findings []Finding
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil // arquivo ilegível não derruba o scan
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxFileBytes {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		found, err := scanFile(path, filepath.ToSlash(rel))
		if err == nil {
			findings = append(findings, found...)
		}
		return nil
	})
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
	return findings, err
}

func scanFile(path, rel string) ([]Finding, error) {
	ext := strings.ToLower(filepath.Ext(rel))
	applicable := make([]Rule, 0, len(Rules))
	for _, rule := range Rules {
		if len(rule.Exts) == 0 || contains(rule.Exts, ext) {
			applicable = append(applicable, rule)
		}
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var out []Finding
	reader := bufio.NewScanner(file)
	reader.Buffer(make([]byte, 0, 64*1024), maxLineBytes)
	for line := 1; reader.Scan(); line++ {
		text := reader.Text()
		if line == 1 && strings.ContainsRune(text, 0) {
			return nil, nil // binário
		}
		if strings.Contains(text, ignoreMarker) {
			continue
		}
		for _, rule := range applicable {
			if rule.Pattern.MatchString(text) {
				out = append(out, Finding{
					RuleID: rule.ID, Message: rule.Message, Severity: rule.Severity, CWE: rule.CWE, Secret: rule.Secret,
					Path: rel, Line: line, SnippetHash: snippetHash(rule.ID, text),
				})
			}
		}
	}
	return out, reader.Err()
}

// snippetHash normaliza o espaço em branco e devolve 16 bytes do SHA-256 em hexadecimal. É a identidade do trecho para o
// Telvyn: mover a linha não muda o hash; mudar o código muda.
func snippetHash(ruleID, line string) string {
	normalized := strings.Join(strings.Fields(line), " ")
	sum := sha256.Sum256([]byte(ruleID + "\x00" + normalized))
	return hex.EncodeToString(sum[:16])
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}
