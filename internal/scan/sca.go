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
	seen := map[string]bool{}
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
			purls = parsePom(path)
		case "yarn.lock":
			purls = parseYarnLock(path)
		case "pnpm-lock.yaml":
			purls = parsePnpmLock(path)
		case "package.json":
			purls = parsePackageJSON(path)
		case "Pipfile.lock":
			purls = parsePipfileLock(path)
		case "poetry.lock":
			purls = parsePoetryLock(path)
		case "Cargo.lock":
			purls = parseCargoLock(path)
		case "composer.lock":
			purls = parseComposerLock(path)
		case "Gemfile.lock":
			purls = parseGemfileLock(path)
		case "packages.lock.json":
			purls = parseNugetLock(path)
		case "gradle.lockfile":
			purls = parseGradleLockfile(path)
		case "build.gradle", "build.gradle.kts":
			purls = parseGradleBuild(path)
		default:
			switch {
			case isRequirementsFile(d.Name()):
				purls = parseRequirements(path)
			case strings.HasSuffix(d.Name(), ".csproj"):
				purls = parseCsproj(path)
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
	return out, err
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

// isRequirementsFile reconhece requirements.txt e as variantes comuns (requirements-dev.txt, requirements/base.txt).
func isRequirementsFile(name string) bool {
	return strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt") || name == "base.txt" || name == "dev.txt" || name == "prod.txt"
}

func parseRequirements(path string) []string {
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
		}
	}
	return out
}

type pomDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

type pomProject struct {
	Dependencies []pomDependency `xml:"dependencies>dependency"`
	Managed      []pomDependency `xml:"dependencyManagement>dependencies>dependency"`
}

func parsePom(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var project pomProject
	if xml.Unmarshal(raw, &project) != nil {
		return nil
	}
	var out []string
	for _, dep := range append(project.Dependencies, project.Managed...) {
		version := strings.TrimSpace(dep.Version)
		if dep.GroupID == "" || dep.ArtifactID == "" || version == "" || strings.Contains(version, "${") ||
			strings.ContainsAny(version, "[](),") {
			continue
		}
		out = append(out, "pkg:maven/"+strings.TrimSpace(dep.GroupID)+"/"+strings.TrimSpace(dep.ArtifactID)+"@"+version)
	}
	return out
}
