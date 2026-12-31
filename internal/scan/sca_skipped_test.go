package scan

import (
	"reflect"
	"sort"
	"testing"
)

func scanOf(t *testing.T, files map[string]string) DependencyResult {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		write(t, root, rel, content)
	}
	result, err := ScanDependencies(root)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func skippedKeys(r DependencyResult) []string {
	out := []string{}
	for _, s := range r.Skipped {
		out = append(out, s.File+" | "+s.Name+" "+s.Spec+" | "+s.Reason)
	}
	sort.Strings(out)
	return out
}

func TestScanReportsWhatItCouldNotRead(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"package.json sem lockfile: faixa, tag, git e local", map[string]string{"package.json": `{"dependencies":{"ok":"1.0.0","range":"^1.2.0","tag":"latest","gitdep":"github:a/b","loc":"file:../x","ws":"workspace:*"}}`},
			[]string{"package.json | gitdep github:a/b | origem git, URL ou caminho local", "package.json | loc file:../x | origem git, URL ou caminho local",
				"package.json | range ^1.2.0 | versão não fixa (faixa ou tag)", "package.json | tag latest | versão não fixa (faixa ou tag)",
				"package.json | ws workspace:* | origem git, URL ou caminho local"}},

		{"requirements sem ==, editável e URL; opções e comentários são ignorados", map[string]string{"requirements.txt": "# c\n-r base.txt\n--index-url https://x\nflask>=1.0\ndjango\nokpkg==1.0\n-e .\nmypkg @ https://x/y.zip\nrequests[security]~=2.0 ; python_version>'3'\n"},
			[]string{"requirements.txt | django  | sem versão fixa", "requirements.txt | flask >=1.0 | versão não fixa (faixa ou tag)",
				"requirements.txt | mypkg @ https://x/y.zip | origem git, URL ou caminho local", "requirements.txt | requests ~=2.0 | versão não fixa (faixa ou tag)"}},

		{"pom: propriedade do próprio pom e dependencyManagement são resolvidos; o resto é avisado", map[string]string{"pom.xml": `<project><properties><spring.version>5.3.1</spring.version></properties>
<dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>gerenciada</artifactId><version>2.0</version></dependency></dependencies></dependencyManagement>
<dependencies>
<dependency><groupId>org.springframework</groupId><artifactId>spring-core</artifactId><version>${spring.version}</version></dependency>
<dependency><groupId>g</groupId><artifactId>gerenciada</artifactId></dependency>
<dependency><groupId>g</groupId><artifactId>externa</artifactId><version>${vem.do.pai}</version></dependency>
<dependency><groupId>g</groupId><artifactId>sem-versao</artifactId></dependency>
<dependency><groupId>g</groupId><artifactId>faixa</artifactId><version>[1.0,2.0)</version></dependency>
</dependencies></project>`},
			[]string{"pom.xml | g:externa ${vem.do.pai} | versão por variável que não está neste arquivo", "pom.xml | g:faixa [1.0,2.0) | versão não fixa (faixa ou tag)",
				"pom.xml | g:sem-versao  | sem versão (herdada do pai ou de um BOM)"}},

		{"gradle: variável e faixa", map[string]string{"build.gradle": "dependencies {\n implementation 'a:fixa:1.0'\n api \"b:var:$ver\"\n implementation 'c:faixa:1.+'\n}\n"},
			[]string{"build.gradle | b:var $ver | versão por variável que não está neste arquivo", "build.gradle | c:faixa 1.+ | versão não fixa (faixa ou tag)"}},

		{"csproj com faixa e com propriedade", map[string]string{"app.csproj": `<Project><ItemGroup><PackageReference Include="A" Version="1.0.0"/><PackageReference Include="B" Version="[1.0,2.0)"/><PackageReference Include="C" Version="$(CVer)"/></ItemGroup></Project>`},
			[]string{"app.csproj | B [1.0,2.0) | versão não fixa (faixa ou tag)", "app.csproj | C $(CVer) | versão por variável que não está neste arquivo"}},

		{"Cargo git e composer dev-", map[string]string{"Cargo.lock": "[[package]]\nname = \"gitdep\"\nversion = \"1.0.0\"\nsource = \"git+https://github.com/x/y\"\n\n[[package]]\nname = \"raiz\"\nversion = \"0.1.0\"\n",
			"composer.lock": `{"packages":[{"name":"a/b","version":"dev-main"}]}`},
			[]string{"Cargo.lock | gitdep 1.0.0 | origem git, URL ou caminho local", "composer.lock | a/b dev-main | versão não fixa (faixa ou tag)"}},

		{"Gemfile.lock: gem de git não vai para o RubyGems", map[string]string{"Gemfile.lock": "GIT\n  remote: https://github.com/x/y.git\n  revision: abc\n  specs:\n    meugem (0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rails (5.2.0)\n"},
			[]string{"Gemfile.lock | meugem 0.1.0 | origem git, URL ou caminho local"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := skippedKeys(scanOf(t, tc.files)); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got:\n%q\nwant:\n%q", got, tc.want)
			}
		})
	}
}

func TestMavenResolvesPropertiesAndManagedVersions(t *testing.T) {
	got := purlsOf(t, map[string]string{"pom.xml": `<project><properties><spring.version>5.3.1</spring.version></properties>
<dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>gerenciada</artifactId><version>2.0</version></dependency></dependencies></dependencyManagement>
<dependencies>
<dependency><groupId>org.springframework</groupId><artifactId>spring-core</artifactId><version>${spring.version}</version></dependency>
<dependency><groupId>g</groupId><artifactId>gerenciada</artifactId></dependency>
</dependencies></project>`})
	want := []string{"pkg:maven/g/gerenciada@2.0", "pkg:maven/org.springframework/spring-core@5.3.1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestSkippedIsEmptyWhenEverythingIsPinned(t *testing.T) {
	r := scanOf(t, map[string]string{"package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}`, "package.json": `{"dependencies":{"a":"^1.0.0"}}`})
	if len(r.Skipped) != 0 || len(r.Components) != 1 {
		t.Fatalf("o package.json com lockfile ao lado não é lido nem avisado: %+v", r)
	}
}
