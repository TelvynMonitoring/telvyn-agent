package scan

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"fmt"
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
func parsePackageJSON(path string, sk *skipper) []string {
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
			} else {
				sk.add(path, name, version, classifySpec(version))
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
func parseCargoLock(path string, sk *skipper) []string {
	var out []string
	for _, block := range tomlPackages(path) {
		source := block["source"]
		if block["name"] == "" || block["version"] == "" || source == "" {
			continue // o próprio crate e as dependências por caminho não têm source
		}
		if strings.HasPrefix(source, "registry+") || strings.HasPrefix(source, "sparse+") {
			out = append(out, "pkg:cargo/"+block["name"]+"@"+block["version"])
		} else {
			sk.add(path, block["name"], block["version"], reasonOrigin)
		}
	}
	return out
}

func parseComposerLock(path string, sk *skipper) []string {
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
		if !strings.Contains(p.Name, "/") {
			continue
		}
		if exactVersion.MatchString(version) {
			out = append(out, "pkg:composer/"+p.Name+"@"+version)
		} else {
			sk.add(path, p.Name, p.Version, reasonRange)
		}
	}
	return out
}

// parseGemfileLock lê só as specs da seção GEM (4 espaços de recuo); as linhas com mais recuo são faixas de dependência.
func parseGemfileLock(path string, sk *skipper) []string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var out []string
	inSpecs := false
	section := ""
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.TrimSpace(line) == "specs:":
			inSpecs = true
		case line != "" && !strings.HasPrefix(line, " "):
			inSpecs = false
			section = strings.TrimSpace(line)
		case inSpecs:
			if m := gemSpecLine.FindStringSubmatch(line); m != nil {
				if section == "GEM" {
					out = append(out, "pkg:gem/"+m[1]+"@"+m[2])
				} else { // GIT e PATH: não vêm do rubygems.org
					sk.add(path, m[1], m[2], reasonOrigin)
				}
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

func parseCsproj(path string, sk *skipper) []string {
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
		switch {
		case ref.Include == "" || version == "":
		case exactVersion.MatchString(version):
			out = append(out, "pkg:nuget/"+url.PathEscape(ref.Include)+"@"+version)
		case strings.Contains(version, "$("):
			sk.add(path, ref.Include, version, reasonVariable)
		default:
			sk.add(path, ref.Include, version, reasonRange)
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
func parseGradleBuild(path string, sk *skipper) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range gradleCoord.FindAllStringSubmatch(string(raw), -1) {
		out = append(out, mavenPurl(m[1], m[2], m[3]))
	}
	for _, m := range gradleAnyCoord.FindAllStringSubmatch(string(raw), -1) {
		version := m[3]
		switch {
		case strings.Contains(version, "$"):
			sk.add(path, m[1]+":"+m[2], version, reasonVariable)
		case strings.ContainsAny(version, "+[]()"), !gradleCoord.MatchString(m[0]) && version != "" && version[0] >= '0' && version[0] <= '9':
			sk.add(path, m[1]+":"+m[2], version, reasonRange)
		}
	}
	return out
}

var gradleAnyCoord = regexp.MustCompile(`["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([$\[(+0-9][^"'\s:]*)["']`)

// parseGoSum cobre o que o go.mod não lista (módulos indiretos em projetos antigos). Linhas "/go.mod" só provam que o módulo
// foi consultado, não que entrou no build, então ficam de fora; de cada módulo vale só a maior versão (a que o Go escolhe),
// e quem já está no go.mod sibling usa a versão de lá.
func parseGoSum(path string) []string {
	goMod := filepath.Join(filepath.Dir(path), "go.mod")
	if goDirectiveAtLeast117(goMod) {
		return nil // desde o Go 1.17 o go.mod lista todo módulo que entra no build; o que só está no go.sum não é compilado
	}
	known := map[string]bool{}
	for _, purl := range parseGoMod(goMod) {
		known[strings.TrimPrefix(purl[:strings.LastIndex(purl, "@")], "pkg:golang/")] = true
	}
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	best := map[string]string{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || strings.HasSuffix(fields[1], "/go.mod") || !strings.HasPrefix(fields[1], "v") || known[fields[0]] {
			continue
		}
		version := strings.TrimSuffix(fields[1], "+incompatible")
		if current, ok := best[fields[0]]; !ok || goVersionLess(current, version) {
			best[fields[0]] = version
		}
	}
	var out []string
	for module, version := range best {
		out = append(out, "pkg:golang/"+module+"@"+version)
	}
	return out
}

// goDirectiveAtLeast117 diz se o go.mod declara "go 1.17" ou mais novo (poda do grafo de módulos).
func goDirectiveAtLeast117(goMod string) bool {
	raw, err := os.ReadFile(goMod)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "go" {
			parts := strings.SplitN(fields[1], ".", 3)
			if len(parts) < 2 {
				return false
			}
			major, minor := 0, 0
			fmt.Sscanf(parts[0], "%d", &major)
			fmt.Sscanf(parts[1], "%d", &minor)
			return major > 1 || (major == 1 && minor >= 17)
		}
	}
	return false
}

// goVersionLess compara versões semver do Go só pelo necessário: números do núcleo e, empatando, a final vence a pré-release.
func goVersionLess(a, b string) bool {
	core := func(v string) ([]int, bool) {
		v = strings.TrimPrefix(v, "v")
		pre := false
		if i := strings.IndexAny(v, "-+"); i >= 0 {
			pre = v[i] == '-'
			v = v[:i]
		}
		var nums []int
		for _, part := range strings.Split(v, ".") {
			n := 0
			for _, r := range part {
				n = n*10 + int(r-'0')
			}
			nums = append(nums, n)
		}
		return nums, pre
	}
	na, preA := core(a)
	nb, preB := core(b)
	for i := 0; i < len(na) && i < len(nb); i++ {
		if na[i] != nb[i] {
			return na[i] < nb[i]
		}
	}
	if preA != preB {
		return preA && !preB
	}
	return a < b // mesma base (por exemplo duas pseudo-versões): o carimbo de data no texto decide
}

var mixHexLine = regexp.MustCompile(`\{:hex,\s*:([A-Za-z0-9_]+),\s*"([^"]+)"`)

// parseMixLock lê só os pacotes do Hex; o nome vem do átomo (a chave do mapa pode ser outro nome) e dependências git ficam de fora.
func parseMixLock(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range mixHexLine.FindAllStringSubmatch(string(raw), -1) {
		out = append(out, "pkg:hex/"+m[1]+"@"+m[2])
	}
	return out
}

func parsePubspecLock(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var lock struct {
		Packages map[string]struct {
			Source  string `yaml:"source"`
			Version string `yaml:"version"`
		} `yaml:"packages"`
	}
	if yaml.Unmarshal(raw, &lock) != nil {
		return nil
	}
	var out []string
	for name, pkg := range lock.Packages {
		if pkg.Source == "hosted" && pkg.Version != "" {
			out = append(out, "pkg:pub/"+name+"@"+pkg.Version)
		}
	}
	return out
}

// parseSwiftResolved lê o Package.resolved nas versões 1 (object.pins/repositoryURL) e 2/3 (pins/location). Pins presos a
// branch ou commit não têm versão e ficam de fora.
func parseSwiftResolved(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	type pin struct {
		RepositoryURL string `json:"repositoryURL"`
		Location      string `json:"location"`
		State         struct {
			Version string `json:"version"`
		} `json:"state"`
	}
	var file struct {
		Pins   []pin `json:"pins"`
		Object struct {
			Pins []pin `json:"pins"`
		} `json:"object"`
	}
	if json.Unmarshal(raw, &file) != nil {
		return nil
	}
	var out []string
	for _, p := range append(file.Pins, file.Object.Pins...) {
		location := p.Location
		if location == "" {
			location = p.RepositoryURL
		}
		if name := swiftName(location); name != "" && p.State.Version != "" {
			out = append(out, "pkg:swift/"+name+"@"+p.State.Version)
		}
	}
	return out
}

// swiftName reduz o endereço do repositório ao nome que o OSV usa: sem esquema, sem usuário@ e sem .git.
func swiftName(location string) string {
	name := strings.TrimSpace(location)
	if i := strings.Index(name, "://"); i >= 0 {
		name = name[i+3:]
	}
	name = strings.TrimPrefix(name, "git@")
	name = strings.Replace(name, ":", "/", 1)
	return strings.TrimSuffix(name, ".git")
}
