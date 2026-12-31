package scan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const awsKey = "AKIAIOSFODNN7EXAMPLE"

func TestScanFindsCodeAndSecretsAndSkipsNoise(t *testing.T) {
	root := t.TempDir()
	write(t, root, "src/UserDao.java", "class A {\n  void f(String id) {\n    stmt.executeQuery(\"SELECT * FROM u WHERE id=\" + id);\n  }\n}\n")
	write(t, root, ".env.example", "AWS_KEY="+awsKey+"\n")
	write(t, root, "web/app.ts", "el.innerHTML = userInput; // telvyn-ignore\nconst ok = 1;\n")
	write(t, root, "node_modules/x/index.js", "eval(input)\n")

	findings, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]Finding{}
	for _, f := range findings {
		ids[f.RuleID] = f
	}
	if f, ok := ids["telvyn.java.sql-injection"]; !ok || f.Path != "src/UserDao.java" || f.Line != 3 {
		t.Fatalf("sql injection não encontrada no lugar certo: %+v", findings)
	}
	if _, ok := ids["telvyn.secret.aws-access-key"]; !ok {
		t.Fatalf("segredo da AWS não encontrado: %+v", findings)
	}
	if _, ok := ids["telvyn.js.inner-html"]; ok {
		t.Fatal("linha com telvyn-ignore não pode gerar achado")
	}
	if _, ok := ids["telvyn.js.eval"]; ok {
		t.Fatal("node_modules não pode ser varrido")
	}
}

func TestSarifNeverCarriesSecretOrSourceCode(t *testing.T) {
	root := t.TempDir()
	write(t, root, "config.py", "token = \""+awsKey+"\"\nresult = eval(user_text)\n")
	findings, _ := Scan(root)

	raw, _ := json.Marshal(SARIF(findings))
	text := string(raw)
	if strings.Contains(text, awsKey) || strings.Contains(text, "user_text") || strings.Contains(text, "snippet") {
		t.Fatalf("o SARIF vazou código ou segredo: %s", text)
	}
	if !strings.Contains(text, snippetHashKey) || !strings.Contains(text, `"version":"2.1.0"`) {
		t.Fatalf("SARIF incompleto: %s", text)
	}
}

func TestSnippetHashIgnoresPositionAndWhitespace(t *testing.T) {
	a := snippetHash("r", "  x = eval( y )")
	b := snippetHash("r", "x = eval( y )")
	if a != b {
		t.Fatal("o hash não pode mudar com a indentação")
	}
	if snippetHash("r", "x = eval( z )") == a {
		t.Fatal("o hash precisa mudar quando o código muda")
	}

	root := t.TempDir()
	write(t, root, "a.py", "x = eval(y)\n")
	first, _ := Scan(root)
	write(t, root, "a.py", "import os\n\nx = eval(y)\n")
	second, _ := Scan(root)
	if first[0].SnippetHash != second[0].SnippetHash || first[0].Line == second[0].Line {
		t.Fatal("mover a linha muda o número, não o hash")
	}
}

func TestComponentsReadsManifests(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"},"node_modules/@types/node":{"version":"20.1.0"},"node_modules/a/node_modules/b":{"version":"1.0.0"},"node_modules/local":{"link":true}}}`)
	write(t, root, "go.mod", "module x\n\nrequire (\n\tgithub.com/foo/bar v1.2.3\n\tgolang.org/x/text v0.3.0 // indirect\n)\nrequire github.com/a/b v2.0.0+incompatible\n")
	write(t, root, "requirements.txt", "# c\nrequests==2.25.0\nDjango[argon2]==3.2.1 ; python_version>'3'\nflask>=2\n-r other.txt\n")
	write(t, root, "pom.xml", `<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${v}</version></dependency></dependencies></project>`)

	components, err := Components(root)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, c := range components {
		got[c.Purl] = true
	}
	for _, want := range []string{
		"pkg:npm/lodash@4.17.20", "pkg:npm/%40types/node@20.1.0", "pkg:npm/b@1.0.0",
		"pkg:golang/github.com/foo/bar@v1.2.3", "pkg:golang/golang.org/x/text@v0.3.0", "pkg:golang/github.com/a/b@v2.0.0",
		"pkg:pypi/requests@2.25.0", "pkg:pypi/django@3.2.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
	} {
		if !got[want] {
			t.Errorf("faltou %s em %v", want, got)
		}
	}
	if len(got) != 9 {
		t.Errorf("esperava 9 componentes (sem intervalos, links nem ${...}), vieram %d: %v", len(got), got)
	}
}

func TestNormalizeRepoStripsCredentialsAndSuffix(t *testing.T) {
	cases := map[string]string{
		"git@github.com:acme/app.git":                            "https://github.com/acme/app",
		"https://x-access-token:SEGREDO@github.com/acme/app.git": "https://github.com/acme/app",
		"ssh://git@gitlab.com/acme/app.git":                      "https://gitlab.com/acme/app",
		"https://github.com/acme/app/":                           "https://github.com/acme/app",
		"":                                                       "",
	}
	for in, want := range cases {
		got := NormalizeRepo(in)
		if got != want || strings.Contains(got, "SEGREDO") {
			t.Errorf("NormalizeRepo(%q) = %q, queria %q", in, got, want)
		}
	}
}

func TestExceedsGateOnlyForNewFindingsAtThreshold(t *testing.T) {
	if ExceedsGate(map[string]int{"medium": 3}, "high") {
		t.Fatal("medium não alcança high")
	}
	if !ExceedsGate(map[string]int{"low": 1, "critical": 1}, "high") {
		t.Fatal("critical alcança high")
	}
	if ExceedsGate(map[string]int{"critical": 5}, "none") || ExceedsGate(nil, "low") {
		t.Fatal("none e sem achado novo nunca barram")
	}
	if !ValidFailOn("HIGH") || ValidFailOn("altissima") {
		t.Fatal("validação do --fail-on")
	}
}

func TestClientRefusesPlainHTTPAndUsesBearer(t *testing.T) {
	if _, err := NewClient("http://telvyn.exemplo.com", "tok"); err == nil {
		t.Fatal("http fora do localhost deve ser recusado")
	}
	if _, err := NewClient("https://telvyn.exemplo.com", ""); err == nil {
		t.Fatal("token vazio deve ser recusado")
	}

	var auth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/api/ingest/v1/scan/capabilities":
			_, _ = w.Write([]byte(`{"capabilities":["sca","sast"],"module_enabled":true}`))
		case "/api/ingest/v1/sast/scan":
			_, _ = w.Write([]byte(`{"total":2,"new":1,"fixed":0,"reopened":0,"new_by_severity":{"high":1}}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"tenant module disabled: APPSEC"}`))
		}
	}))
	defer server.Close()

	client, err := NewClient(server.URL, "iwI_teste")
	if err != nil {
		t.Fatal(err)
	}
	caps, err := client.Capabilities(context.Background())
	if err != nil || !caps.Has("sast") || auth != "Bearer iwI_teste" {
		t.Fatalf("capacidades: %+v err=%v auth=%q", caps, err, auth)
	}
	resp, err := client.PostSAST(context.Background(), SASTRequest{Repo: "https://github.com/a/b", Branch: "main", ScanID: "s1"})
	if err != nil || resp.New != 1 || !ExceedsGate(resp.NewBySeverity, "high") {
		t.Fatalf("envio: %+v err=%v", resp, err)
	}
	if _, err := client.PostSCA(context.Background(), SCARequest{}); err == nil || !strings.Contains(err.Error(), "módulo") {
		t.Fatalf("módulo desligado deveria dar mensagem clara, veio: %v", err)
	}
}

func TestClientDoesNotFollowRedirectsSoTheTokenNeverLeaves(t *testing.T) {
	hits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/capturado", http.StatusFound)
	}))
	defer redirector.Close()

	client, err := NewClient(redirector.URL, "iwI_segredo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Capabilities(context.Background()); err == nil {
		t.Fatal("um redirecionamento deveria virar erro, não ser seguido")
	}
	if hits != 0 {
		t.Fatalf("o destino do redirecionamento recebeu %d pedido(s): o token teria vazado", hits)
	}
}
