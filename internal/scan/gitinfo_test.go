package scan

import "testing"

func TestNormalizeRepoHandlesSelfHostedAddresses(t *testing.T) {
	cases := map[string]string{
		"https://github.com/acme/app.git":                  "https://github.com/acme/app",
		"git@git.empresa.local:grupo/app.git":              "https://git.empresa.local/grupo/app",
		"ssh://git@git.empresa.local:2222/grupo/app.git":   "https://git.empresa.local/grupo/app", // 2222 é a porta do SSH, não do site
		"ssh://git@git.empresa.local/grupo/sub/app":        "https://git.empresa.local/grupo/sub/app",
		"https://git.empresa.local:8443/grupo/app.git":     "https://git.empresa.local:8443/grupo/app", // porta HTTPS é do endereço
		"https://token:secret@git.empresa.local/grupo/app": "https://git.empresa.local/grupo/app",
		"": "",
	}
	for input, want := range cases {
		if got := NormalizeRepo(input); got != want {
			t.Errorf("NormalizeRepo(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestDetectContextBuildsTheRepoFromGitLabServerVariables(t *testing.T) {
	t.Setenv("GITHUB_REPOSITORY", "")
	t.Setenv("CI_PROJECT_URL", "")
	t.Setenv("CI_SERVER_URL", "https://git.empresa.local:8443")
	t.Setenv("CI_PROJECT_PATH", "grupo/app")
	if got := DetectContext(t.TempDir(), Context{}).Repo; got != "https://git.empresa.local:8443/grupo/app" {
		t.Fatalf("repo = %q", got)
	}
}
