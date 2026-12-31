package scan

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

// NormalizeRepo devolve a URL https do repositório SEM credenciais (tokens em URL de CI nunca saem da máquina),
// convertendo o formato ssh (git@github.com:acme/app.git) e tirando o sufixo .git.
func NormalizeRepo(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return ""
	}
	if strings.HasPrefix(value, "git@") && strings.Contains(value, ":") {
		value = "https://" + strings.Replace(strings.TrimPrefix(value, "git@"), ":", "/", 1)
	}
	viaSSH := strings.HasPrefix(value, "ssh://")
	if viaSSH {
		value = "https://" + strings.TrimPrefix(strings.TrimPrefix(value, "ssh://"), "git@")
	}
	u, err := url.Parse(value)
	if err != nil || u.Host == "" {
		return ""
	}
	if viaSSH {
		u.Host = u.Hostname() // a porta de um endereço ssh é a do SSH, não a do site
	}
	u.User = nil
	u.RawQuery, u.Fragment = "", ""
	u.Scheme = "https"
	u.Path = strings.TrimSuffix(strings.TrimSuffix(u.Path, "/"), ".git")
	return u.String()
}

// Context é a identidade do que foi analisado: repositório, branch e commit.
type Context struct {
	Repo, Branch, Commit string
}

// DetectContext lê primeiro as variáveis de CI (GitHub Actions, GitLab CI) e, na falta delas, o git local.
// Os valores explícitos (flags) têm precedência e entram em override.
func DetectContext(dir string, override Context) Context {
	out := override
	if out.Repo == "" {
		switch {
		case os.Getenv("GITHUB_REPOSITORY") != "":
			server := os.Getenv("GITHUB_SERVER_URL")
			if server == "" {
				server = "https://github.com"
			}
			out.Repo = NormalizeRepo(server + "/" + os.Getenv("GITHUB_REPOSITORY"))
		case os.Getenv("CI_PROJECT_URL") != "":
			out.Repo = NormalizeRepo(os.Getenv("CI_PROJECT_URL"))
		case os.Getenv("CI_SERVER_URL") != "" && os.Getenv("CI_PROJECT_PATH") != "":
			out.Repo = NormalizeRepo(strings.TrimSuffix(os.Getenv("CI_SERVER_URL"), "/") + "/" + os.Getenv("CI_PROJECT_PATH"))
		default:
			out.Repo = NormalizeRepo(git(dir, "config", "--get", "remote.origin.url"))
		}
	} else {
		out.Repo = NormalizeRepo(out.Repo)
	}
	if out.Branch == "" {
		out.Branch = firstNonEmpty(os.Getenv("TELVYN_BRANCH"), os.Getenv("GITHUB_HEAD_REF"), os.Getenv("GITHUB_REF_NAME"),
			os.Getenv("CI_COMMIT_REF_NAME"), git(dir, "rev-parse", "--abbrev-ref", "HEAD"))
	}
	if out.Commit == "" {
		out.Commit = firstNonEmpty(os.Getenv("GITHUB_SHA"), os.Getenv("CI_COMMIT_SHA"), git(dir, "rev-parse", "HEAD"))
	}
	return out
}

// DefaultScanID usa o id da execução do CI quando existe (reexecutar o mesmo job não duplica) e, fora do CI, o horário.
func DefaultScanID(kind string) string {
	if run := os.Getenv("GITHUB_RUN_ID"); run != "" {
		return fmt.Sprintf("%s-gh-%s-%s", kind, run, firstNonEmpty(os.Getenv("GITHUB_RUN_ATTEMPT"), "1"))
	}
	if pipeline := os.Getenv("CI_PIPELINE_ID"); pipeline != "" {
		return fmt.Sprintf("%s-gl-%s-%s", kind, pipeline, firstNonEmpty(os.Getenv("CI_JOB_ID"), "0"))
	}
	return fmt.Sprintf("%s-%d", kind, time.Now().UnixNano())
}

func git(dir string, args ...string) string {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
