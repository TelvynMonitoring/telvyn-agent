package scan

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Leitores dos demais manifestos. Todos seguem a regra do sca.go: só entra versão fixa (a que de fato foi resolvida ou
// fixada), e arquivo ilegível ou malformado não gera componente nem derruba o scan.

var (
	pypiSeparators = regexp.MustCompile(`[-_.]+`)
	exactVersion   = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)*([-+.][0-9A-Za-z.+-]+)?$`)
	gradleCoord    = regexp.MustCompile(`["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([0-9][A-Za-z0-9_.-]*)["']`)
	gradleLockLine = regexp.MustCompile(`^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([0-9][A-Za-z0-9_.-]*)=`)
	gemSpecLine    = regexp.MustCompile(`^ {4}([A-Za-z0-9_.-]+) \(([0-9][A-Za-z0-9.]*)(-[^)]*)?\)$`)
	tomlValue      = regexp.MustCompile(`^(\w+)\s*=\s*"([^"]*)"`)
)

// npmLockfiles são os arquivos que, quando existem ao lado do package.json, o substituem como fonte da verdade.
var npmLockfiles = []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}

func pypiPurl(name, version string) string {
	return "pkg:pypi/" + strings.ToLower(pypiSeparators.ReplaceAllString(name, "-")) + "@" + version
}

func mavenPurl(group, artifact, version string) string {
	return "pkg:maven/" + group + "/" + artifact + "@" + version
}

// splitNpmSpec separa "@escopo/nome@faixa" em nome e faixa.
func splitNpmSpec(spec string) (name, rng string) {
	spec = strings.Trim(strings.TrimSpace(spec), `"'`)
	at := strings.LastIndex(spec, "@")
	if at <= 0 {
		return "", ""
	}
	return spec[:at], spec[at+1:]
}

func parseYarnLock(path string) []string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var out []string
	name := ""
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case !strings.HasPrefix(line, " "):
			name = ""
			header := strings.TrimSuffix(strings.TrimSpace(line), ":")
			first := strings.TrimSpace(strings.Split(header, ",")[0])
			if n, rng := splitNpmSpec(first); n != "" && !strings.Contains(rng, "workspace:") && !strings.HasPrefix(rng, "patch:") {
				name = n
			}
		case name != "":
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "version") {
				version := strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(trimmed, "version"), ":")), `"`)
				if exactVersion.MatchString(version) && !strings.Contains(version, "use.local") {
					out = append(out, npmPurl(name, version))
				}
				name = ""
			}
		}
	}
	return out
}

func parsePnpmLock(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var lock struct {
		Packages map[string]yaml.Node `yaml:"packages"`
	}
	if yaml.Unmarshal(raw, &lock) != nil {
		return nil
	}
	var out []string
	for key := range lock.Packages {
		key = strings.TrimPrefix(strings.TrimSpace(key), "/")
		if i := strings.Index(key, "("); i > 0 { // sufixo de peer dependency (v6+)
			key = key[:i]
		}
		var name, version string
		slash := strings.LastIndex(key, "/")
		if last := key[slash+1:]; slash > 0 && last != "" && last[0] >= '0' && last[0] <= '9' { // v5: nome/versão[_peer]
			name, version = key[:slash], last
			if i := strings.Index(version, "_"); i > 0 {
				version = version[:i]
			}
		} else if at := strings.LastIndex(key, "@"); at > 0 { // v6 e v9: nome@versão
			name, version = key[:at], key[at+1:]
		}
		if name != "" && exactVersion.MatchString(version) {
			out = append(out, npmPurl(name, version))
		}
	}
	return out
}

// parsePackageJSON só vale quando não há lockfile na pasta: sem ele, só as versões escritas exatas são conhecidas.
func parsePackageJSON(path string) []string {
	dir := filepath.Dir(path)
	for _, lockfile := range npmLockfiles {
		if _, err := os.Stat(filepath.Join(dir, lockfile)); err == nil {
			return nil
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var manifest struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal(raw, &manifest) != nil {
		return nil
	}
	var out []string
	for _, group := range []map[string]string{manifest.Dependencies, manifest.DevDependencies} {
		for name, version := range group {
			if exactVersion.MatchString(version) {
				out = append(out, npmPurl(name, strings.TrimPrefix(version, "v")))
			}
		}
	}
	return out
}

func parsePipfileLock(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var lock struct {
		Default map[string]struct{ Version string } `json:"default"`
		Develop map[string]struct{ Version string } `json:"develop"`
	}
	if json.Unmarshal(raw, &lock) != nil {
		return nil
	}
	var out []string
	for _, group := range []map[string]struct{ Version string }{lock.Default, lock.Develop} {
		for name, entry := range group {
			if version := strings.TrimPrefix(entry.Version, "=="); version != entry.Version && version != "" {
				out = append(out, pypiPurl(name, version))
			}
		}
	}
	return out
}

// tomlPackages lê os blocos [[package]] de um lockfile TOML (poetry.lock, Cargo.lock) como mapas campo→valor simples.
func tomlPackages(path string) []map[string]string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var blocks []map[string]string
	var current map[string]string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case line == "[[package]]":
			current = map[string]string{}
			blocks = append(blocks, current)
		case strings.HasPrefix(line, "["):
			current = nil // sub-tabela ([package.dependencies], [metadata]): os campos dela não são do pacote
		case current != nil:
			if m := tomlValue.FindStringSubmatch(line); m != nil {
				current[m[1]] = m[2]
			}
		}
	}
	return blocks
}

func parsePoetryLock(path string) []string {
	var out []string
	for _, block := range tomlPackages(path) {
		if block["name"] != "" && block["version"] != "" {
			out = append(out, pypiPurl(block["name"], block["version"]))
		}
	}
	return out
}

// parseCargoLock ignora o que não vem do registry (o próprio crate, dependências por caminho ou git): o OSV não os conhece.
func parseCargoLock(path string) []string {
	var out []string
	for _, block := range tomlPackages(path) {
		if block["name"] != "" && block["version"] != "" && strings.HasPrefix(block["source"], "registry+") {
			out = append(out, "pkg:cargo/"+block["name"]+"@"+block["version"])
		}
	}
	return out
}

func parseComposerLock(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	type pkg struct{ Name, Version string }
	var lock struct {
		Packages    []pkg `json:"packages"`
		PackagesDev []pkg `json:"packages-dev"`
	}
	if json.Unmarshal(raw, &lock) != nil {
		return nil
	}
	var out []string
	for _, p := range append(lock.Packages, lock.PackagesDev...) {
		version := strings.TrimPrefix(p.Version, "v")
		if strings.Contains(p.Name, "/") && exactVersion.MatchString(version) {
			out = append(out, "pkg:composer/"+p.Name+"@"+version)
		}
	}
	return out
}

// parseGemfileLock lê só as specs da seção GEM (4 espaços de recuo); as linhas com mais recuo são faixas de dependência.
func parseGemfileLock(path string) []string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var out []string
	inSpecs := false
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.TrimSpace(line) == "specs:":
			inSpecs = true
		case line != "" && !strings.HasPrefix(line, " "):
			inSpecs = false
		case inSpecs:
			if m := gemSpecLine.FindStringSubmatch(line); m != nil {
				out = append(out, "pkg:gem/"+m[1]+"@"+m[2])
			}
		}
	}
	return out
}

func parseNugetLock(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var lock struct {
		Dependencies map[string]map[string]struct{ Resolved string } `json:"dependencies"`
	}
	if json.Unmarshal(raw, &lock) != nil {
		return nil
	}
	var out []string
	for _, framework := range lock.Dependencies {
		for name, entry := range framework {
			if entry.Resolved != "" {
				out = append(out, "pkg:nuget/"+url.PathEscape(name)+"@"+entry.Resolved)
			}
		}
	}
	return out
}

func parseCsproj(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var project struct {
		References []struct {
			Include      string `xml:"Include,attr"`
			Version      string `xml:"Version,attr"`
			VersionChild string `xml:"Version"`
		} `xml:"ItemGroup>PackageReference"`
	}
	if xml.Unmarshal(raw, &project) != nil {
		return nil
	}
	var out []string
	for _, ref := range project.References {
		version := strings.TrimSpace(ref.Version + ref.VersionChild)
		if ref.Include != "" && exactVersion.MatchString(version) {
			out = append(out, "pkg:nuget/"+url.PathEscape(ref.Include)+"@"+version)
		}
	}
	return out
}

func parseGradleLockfile(path string) []string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var out []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if m := gradleLockLine.FindStringSubmatch(strings.TrimSpace(scanner.Text())); m != nil {
			out = append(out, mavenPurl(m[1], m[2], m[3]))
		}
	}
	return out
}

// parseGradleBuild pega as coordenadas "grupo:artefato:versão" escritas com versão fixa; versão por variável ($x) ou
// faixa (1.+) não casa e fica de fora.
func parseGradleBuild(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range gradleCoord.FindAllStringSubmatch(string(raw), -1) {
		out = append(out, mavenPurl(m[1], m[2], m[3]))
	}
	return out
}
