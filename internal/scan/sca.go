package scan

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Component é um item do SBOM no formato mínimo que o Telvyn aceita (CycloneDX: só o purl).
type Component struct {
	Purl string `json:"purl"`
}

// Components lê os arquivos de dependência do repositório (ver docs: npm, yarn, pnpm, Go, Python, Maven, Gradle, Rust, PHP,
// Ruby e NuGet) e devolve os componentes sem repetição, ordenados. Só entram versões fixas: intervalos e propriedades
// ${...} são ignorados.
func Components(root string) ([]Component, error) {
	result, err := ScanDependencies(root)
	return result.Components, err
}

// Motivos pelos quais uma dependência não vira componente: sem versão fixa o Telvyn não sabe qual versão avaliar.
const (
	reasonRange    = "versão não fixa (faixa ou tag)"
	reasonVariable = "versão por variável que não está neste arquivo"
	reasonOrigin   = "origem git, URL ou caminho local"
	reasonNoPin    = "sem versão fixa"
	reasonInherit  = "sem versão (herdada do pai ou de um BOM)"
)

// Skipped é uma dependência declarada que ficou fora da análise, com o arquivo e o motivo.
type Skipped struct {
	File   string `json:"file"`
	Name   string `json:"name"`
	Spec   string `json:"spec"`
	Reason string `json:"reason"`
}

// DependencyResult é o que o scan de dependências encontrou: os componentes lidos e o que foi declarado mas não pôde ser avaliado.
type DependencyResult struct {
	Components []Component
	Skipped    []Skipped
}

// skipper junta o que cada leitor não conseguiu avaliar. O ponteiro nulo descarta (leitores chamados sem coleta).
type skipper struct {
	root string
	list []Skipped
}

func (s *skipper) add(path, name, spec, reason string) {
	if s == nil {
		return
	}
	file, err := filepath.Rel(s.root, path)
	if err != nil {
		file = path
	}
	s.list = append(s.list, Skipped{File: filepath.ToSlash(file), Name: name, Spec: spec, Reason: reason})
}

// classifySpec diz por que uma especificação de versão não é fixa: origem fora do registro ou faixa/tag.
func classifySpec(spec string) string {
	if strings.ContainsAny(spec, ":") || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.Contains(spec, "/") {
		return reasonOrigin
	}
	return reasonRange
}

// ScanDependencies faz o mesmo que Components e também devolve as dependências que ficaram de fora, sem repetição e ordenadas.
func ScanDependencies(root string) (DependencyResult, error) {
	seen := map[string]bool{}
	sk := &skipper{root: root}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		var purls []string
		switch d.Name() {
		case "package-lock.json", "npm-shrinkwrap.json":
			purls = parsePackageLock(path)
		case "go.mod":
			purls = parseGoMod(path)
		case "pom.xml":
			purls = parsePom(path, sk)
		case "yarn.lock":
			purls = parseYarnLock(path)
		case "pnpm-lock.yaml":
			purls = parsePnpmLock(path)
		case "package.json":
			purls = parsePackageJSON(path, sk)
		case "Pipfile.lock":
			purls = parsePipfileLock(path)
		case "poetry.lock":
			purls = parsePoetryLock(path)
		case "Cargo.lock":
			purls = parseCargoLock(path, sk)
		case "composer.lock":
			purls = parseComposerLock(path, sk)
		case "Gemfile.lock":
			purls = parseGemfileLock(path, sk)
		case "packages.lock.json":
			purls = parseNugetLock(path)
		case "go.sum":
			purls = parseGoSum(path)
		case "mix.lock":
			purls = parseMixLock(path)
		case "pubspec.lock":
			purls = parsePubspecLock(path)
		case "Package.resolved":
			purls = parseSwiftResolved(path)
		case "gradle.lockfile":
			purls = parseGradleLockfile(path)
		case "build.gradle", "build.gradle.kts":
			purls = parseGradleBuild(path, sk)
		default:
			switch {
			case isRequirementsFile(d.Name()):
				purls = parseRequirements(path, sk)
			case strings.HasSuffix(d.Name(), ".csproj"):
				purls = parseCsproj(path, sk)
			}
		}
		for _, purl := range purls {
			seen[purl] = true
		}
		return nil
	})
	purls := make([]string, 0, len(seen))
	for purl := range seen {
		purls = append(purls, purl)
	}
	sort.Strings(purls)
	out := make([]Component, 0, len(purls))
	for _, purl := range purls {
		out = append(out, Component{Purl: purl})
	}
	return DependencyResult{Components: out, Skipped: uniqueSkipped(sk.list)}, err
}

func uniqueSkipped(list []Skipped) []Skipped {
	seenKey := map[Skipped]bool{}
	out := []Skipped{}
	for _, s := range list {
		if !seenKey[s] {
			seenKey[s] = true
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func npmPurl(name, version string) string {
	return "pkg:npm/" + strings.Replace(name, "@", "%40", 1) + "@" + url.PathEscape(version)
}

type lockEntry struct {
	Version      string               `json:"version"`
	Link         bool                 `json:"link"`
	Dependencies map[string]lockEntry `json:"dependencies"`
}

type packageLock struct {
	Packages     map[string]lockEntry `json:"packages"`
	Dependencies map[string]lockEntry `json:"dependencies"`
}

func parsePackageLock(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var lock packageLock
	if json.Unmarshal(raw, &lock) != nil {
		return nil
	}
	var out []string
	for key, entry := range lock.Packages { // lockfileVersion 2 e 3
		index := strings.LastIndex(key, "node_modules/")
		if key == "" || index < 0 || entry.Link || entry.Version == "" {
			continue
		}
		out = append(out, npmPurl(key[index+len("node_modules/"):], entry.Version))
	}
	var walk func(map[string]lockEntry)
	walk = func(deps map[string]lockEntry) { // lockfileVersion 1
		for name, entry := range deps {
			if entry.Version != "" && !strings.Contains(entry.Version, ":") {
				out = append(out, npmPurl(name, entry.Version))
			}
			walk(entry.Dependencies)
		}
	}
	walk(lock.Dependencies)
	return out
}

func parseGoMod(path string) []string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var out []string
	inBlock := false
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		switch {
		case line == "require (":
			inBlock = true
			continue
		case inBlock && line == ")":
			inBlock = false
			continue
		case strings.HasPrefix(line, "require "):
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		case !inBlock:
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.HasPrefix(fields[1], "v") {
			out = append(out, "pkg:golang/"+fields[0]+"@"+strings.TrimSuffix(fields[1], "+incompatible"))
		}
	}
	return out
}

var requirementLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9._+!-]*)`)

var requirementHead = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$`)

// isRequirementsFile reconhece requirements.txt e as variantes comuns (requirements-dev.txt, requirements/base.txt).
func isRequirementsFile(name string) bool {
	return strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt") || name == "base.txt" || name == "dev.txt" || name == "prod.txt"
}

func parseRequirements(path string, sk *skipper) []string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var out []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if m := requirementLine.FindStringSubmatch(line); m != nil {
			out = append(out, pypiPurl(m[1], m[3]))
			continue
		}
		if i := strings.Index(line, ";"); i >= 0 { // marcador de ambiente
			line = strings.TrimSpace(line[:i])
		}
		if m := requirementHead.FindStringSubmatch(line); m != nil {
			name, rest := m[1], strings.TrimSpace(m[3])
			switch {
			case rest == "":
				sk.add(path, name, "", reasonNoPin)
			case strings.HasPrefix(rest, "@"):
				sk.add(path, name, rest, reasonOrigin)
			default:
				sk.add(path, name, rest, reasonRange)
			}
		}
	}
	return out
}

type pomDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

type pomProperty struct {
	XMLName xml.Name
	Value   string `xml:",chardata"`
}

type pomProject struct {
	Properties struct {
		Items []pomProperty `xml:",any"`
	} `xml:"properties"`
	Dependencies []pomDependency `xml:"dependencies>dependency"`
	Managed      []pomDependency `xml:"dependencyManagement>dependencies>dependency"`
}

var pomVariable = regexp.MustCompile(`\$\{([^}]+)\}`)

// resolvePomVersion troca ${nome} pelas propriedades do próprio pom; o que não estiver aqui continua como ${...}.
func resolvePomVersion(version string, props map[string]string) string {
	for i := 0; i < 5 && strings.Contains(version, "${"); i++ {
		next := pomVariable.ReplaceAllStringFunc(version, func(m string) string {
			if value, ok := props[m[2:len(m)-1]]; ok {
				return value
			}
			return m
		})
		if next == version {
			break
		}
		version = next
	}
	return version
}

func parsePom(path string, sk *skipper) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var project pomProject
	if xml.Unmarshal(raw, &project) != nil {
		return nil
	}
	props := map[string]string{}
	for _, p := range project.Properties.Items {
		props[p.XMLName.Local] = strings.TrimSpace(p.Value)
	}
	managed := map[string]string{} // grupo:artefato -> versão declarada em dependencyManagement
	var out []string
	emit := func(dep pomDependency, fromManagement bool) {
		group, artifact := strings.TrimSpace(dep.GroupID), strings.TrimSpace(dep.ArtifactID)
		if group == "" || artifact == "" {
			return
		}
		name := group + ":" + artifact
		version := resolvePomVersion(strings.TrimSpace(dep.Version), props)
		if version == "" && !fromManagement {
			version = managed[name]
		}
		switch {
		case version == "" && fromManagement:
		case version == "":
			sk.add(path, name, "", reasonInherit)
		case strings.Contains(version, "${"):
			sk.add(path, name, version, reasonVariable)
		case strings.ContainsAny(version, "[](),"):
			sk.add(path, name, version, reasonRange)
		default:
			if fromManagement {
				managed[name] = version
			}
			out = append(out, "pkg:maven/"+group+"/"+artifact+"@"+version)
		}
	}
	for _, dep := range project.Managed { // primeiro, para que as dependências sem versão a encontrem
		emit(dep, true)
	}
	for _, dep := range project.Dependencies {
		emit(dep, false)
	}
	return out
}
