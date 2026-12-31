package scan

import (
	"reflect"
	"testing"
)

func purlsOf(t *testing.T, files map[string]string) []string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		write(t, root, rel, content)
	}
	components, err := Components(root)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, c := range components {
		out = append(out, c.Purl)
	}
	return out
}

func TestComponentsReadsEachManifestFormat(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"yarn.lock v1 com escopo e várias specs", map[string]string{"yarn.lock": `# yarn lockfile v1

"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.12.3"
  resolved "https://x"

lodash@^4.17.0, lodash@~4.17.10:
  version "4.17.20"
`}, []string{"pkg:npm/%40babel/core@7.12.3", "pkg:npm/lodash@4.17.20"}},

		{"yarn.lock berry ignora o workspace", map[string]string{"yarn.lock": `__metadata:
  version: 6

"lodash@npm:^4.17.0":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"

"meu-app@workspace:.":
  version: 0.0.0-use.local
`}, []string{"pkg:npm/lodash@4.17.21"}},

		{"pnpm-lock v9, v6 e v5", map[string]string{"a/pnpm-lock.yaml": `lockfileVersion: '9.0'
packages:
  lodash@4.17.21:
    resolution: {integrity: x}
  '@babel/core@7.12.3(@types/node@1.0.0)':
    resolution: {integrity: x}
`, "b/pnpm-lock.yaml": `lockfileVersion: '6.0'
packages:
  /express@4.17.1:
    resolution: {integrity: x}
`, "c/pnpm-lock.yaml": `lockfileVersion: 5.4
packages:
  /@scope/pkg/1.2.3_react@17.0.0:
    resolution: {integrity: x}
  /minimist/1.2.5:
    resolution: {integrity: x}
`}, []string{"pkg:npm/%40babel/core@7.12.3", "pkg:npm/%40scope/pkg@1.2.3", "pkg:npm/express@4.17.1", "pkg:npm/lodash@4.17.21", "pkg:npm/minimist@1.2.5"}},

		{"package.json sem lockfile lê só versões exatas", map[string]string{"package.json": `{"dependencies":{"express":"4.16.0","lodash":"^4.17.0","left":">=1.0.0","git":"github:a/b","tag":"latest"},"devDependencies":{"mocha":"8.0.1"}}`},
			[]string{"pkg:npm/express@4.16.0", "pkg:npm/mocha@8.0.1"}},

		{"package.json com lockfile ao lado é ignorado", map[string]string{"package.json": `{"dependencies":{"express":"4.16.0"}}`, "package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/express":{"version":"4.18.2"}}}`},
			[]string{"pkg:npm/express@4.18.2"}},

		{"npm-shrinkwrap.json é lido como package-lock", map[string]string{"npm-shrinkwrap.json": `{"lockfileVersion":2,"packages":{"node_modules/minimist":{"version":"1.2.5"}}}`},
			[]string{"pkg:npm/minimist@1.2.5"}},

		{"Pipfile.lock", map[string]string{"Pipfile.lock": `{"default":{"Flask":{"version":"==1.0.2"},"vcs":{"git":"x"}},"develop":{"pytest":{"version":"==6.0.0"}}}`},
			[]string{"pkg:pypi/flask@1.0.2", "pkg:pypi/pytest@6.0.0"}},

		{"poetry.lock normaliza o nome", map[string]string{"poetry.lock": `[[package]]
name = "Typing_Extensions"
version = "3.7.4"
description = "x"

[package.dependencies]
foo = "1.0"

[[package]]
name = "requests"
version = "2.19.0"

[metadata]
lock-version = "2.0"
`}, []string{"pkg:pypi/requests@2.19.0", "pkg:pypi/typing-extensions@3.7.4"}},

		{"requirements com variantes de nome", map[string]string{"requirements-dev.txt": "pytest==6.0.0\n", "requirements/base.txt": "Django==2.2.0\n"},
			[]string{"pkg:pypi/django@2.2.0", "pkg:pypi/pytest@6.0.0"}},

		{"Cargo.lock só registry, sem o próprio crate", map[string]string{"Cargo.lock": `version = 3

[[package]]
name = "meu-crate"
version = "0.1.0"

[[package]]
name = "smallvec"
version = "0.6.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "gitdep"
version = "1.0.0"
source = "git+https://github.com/x/y"
`}, []string{"pkg:cargo/smallvec@0.6.9"}},

		{"composer.lock tira o v e ignora dev-", map[string]string{"composer.lock": `{"packages":[{"name":"guzzlehttp/guzzle","version":"6.5.0"},{"name":"a/b","version":"v1.2.3"},{"name":"c/d","version":"dev-main"}],"packages-dev":[{"name":"phpunit/phpunit","version":"9.5.0"}]}`},
			[]string{"pkg:composer/a/b@1.2.3", "pkg:composer/guzzlehttp/guzzle@6.5.0", "pkg:composer/phpunit/phpunit@9.5.0"}},

		{"Gemfile.lock só specs resolvidas, sem plataforma", map[string]string{"Gemfile.lock": `GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.10.0)
      mini_portile2 (~> 2.3.0)
    nokogiri (1.10.0-x86_64-linux)
    rails (5.2.0)

PLATFORMS
  ruby

DEPENDENCIES
  rails (= 5.2.0)
`}, []string{"pkg:gem/nokogiri@1.10.0", "pkg:gem/rails@5.2.0"}},

		{"NuGet packages.lock.json e csproj", map[string]string{"packages.lock.json": `{"version":1,"dependencies":{"net6.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[12.0.0, )","resolved":"12.0.0"},"Proj":{"type":"Project"}}}}`,
			"app/app.csproj": `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Serilog" Version="2.9.0" /><PackageReference Include="Range" Version="[1.0,2.0)" /><PackageReference Include="Prop" Version="$(V)" /></ItemGroup></Project>`},
			[]string{"pkg:nuget/Newtonsoft.Json@12.0.0", "pkg:nuget/Serilog@2.9.0"}},

		{"Gradle: lockfile, groovy e kotlin, só versão fixa", map[string]string{"gradle.lockfile": "# comment\norg.apache.logging.log4j:log4j-core:2.14.1=compileClasspath\nempty=\n",
			"build.gradle":         "dependencies {\n implementation 'com.google.guava:guava:30.0-jre'\n api \"io.netty:netty-all:$nettyVersion\"\n}\n",
			"app/build.gradle.kts": "dependencies { implementation(\"org.yaml:snakeyaml:1.26\") }\n"},
			[]string{"pkg:maven/com.google.guava/guava@30.0-jre", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:maven/org.yaml/snakeyaml@1.26"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := purlsOf(t, tc.files); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v\nwant %v", got, tc.want)
			}
		})
	}
}

func TestComponentsIgnoresBrokenManifests(t *testing.T) {
	got := purlsOf(t, map[string]string{"composer.lock": "{", "Pipfile.lock": "nope", "pnpm-lock.yaml": ":::", "packages.lock.json": "[", "x.csproj": "<a"})
	if len(got) != 0 {
		t.Fatalf("manifesto quebrado não deveria gerar componente: %v", got)
	}
}

func TestComponentsReadsGoSumMixPubAndSwift(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"go.sum sem go.mod: só hash completo, e só a maior versão de cada módulo", map[string]string{"go.sum": `github.com/a/b v1.0.0 h1:x=
github.com/a/b v1.0.0/go.mod h1:y=
github.com/a/b v1.2.0 h1:z=
github.com/c/d v0.1.0/go.mod h1:w=
golang.org/x/text v0.3.0 h1:q=
`}, []string{"pkg:golang/github.com/a/b@v1.2.0", "pkg:golang/golang.org/x/text@v0.3.0"}},

		{"go.sum só acrescenta o que o go.mod não traz", map[string]string{"go.mod": "module m\n\nrequire github.com/a/b v1.2.0\n", "go.sum": "github.com/a/b v1.0.0 h1:x=\ngithub.com/e/f v2.0.0+incompatible h1:y=\n"},
			[]string{"pkg:golang/github.com/a/b@v1.2.0", "pkg:golang/github.com/e/f@v2.0.0"}},

		{"go.sum ao lado de go.mod com go 1.17 ou mais é ignorado: só o go.mod diz o que entra no build", map[string]string{"go.mod": "module m\n\ngo 1.21\n\nrequire github.com/a/b v1.2.0\n", "go.sum": "github.com/a/b v1.2.0 h1:x=\ngithub.com/so/nosum v1.0.0 h1:y=\n"},
			[]string{"pkg:golang/github.com/a/b@v1.2.0"}},

		{"go.sum ao lado de go.mod antigo (go 1.16) ainda completa", map[string]string{"go.mod": "module m\n\ngo 1.16\n\nrequire github.com/a/b v1.2.0\n", "go.sum": "github.com/so/nosum v1.0.0 h1:y=\n"},
			[]string{"pkg:golang/github.com/a/b@v1.2.0", "pkg:golang/github.com/so/nosum@v1.0.0"}},

		{"go.sum: de duas pseudo-versões vale a mais nova", map[string]string{"go.sum": "golang.org/x/crypto v0.0.0-20190308221718-c2843e01d9a2 h1:a=\ngolang.org/x/crypto v0.0.0-20200622213623-75b288015ac9 h1:b=\ngolang.org/x/crypto v0.0.0-20190308221718-c2843e01d9a2 h1:a=\n"},
			[]string{"pkg:golang/golang.org/x/crypto@v0.0.0-20200622213623-75b288015ac9"}},

		{"mix.lock: nome vem do átomo e git fica de fora", map[string]string{"mix.lock": `%{
  "plug": {:hex, :plug, "1.14.2", "abc", [:mix], [{:mime, "~> 1.0", [hex: :mime, repo: "hexpm", optional: false]}], "hexpm", "def"},
  "phoenix_html": {:hex, :phoenix_html, "3.3.1", "abc", [:mix], [], "hexpm", "def"},
  "meu": {:git, "https://github.com/x/y.git", "abc", []},
}
`}, []string{"pkg:hex/phoenix_html@3.3.1", "pkg:hex/plug@1.14.2"}},

		{"pubspec.lock: só hosted", map[string]string{"pubspec.lock": `packages:
  http:
    dependency: "direct main"
    description:
      name: http
      url: "https://pub.dev"
    source: hosted
    version: "0.12.0"
  local:
    dependency: "direct main"
    description:
      path: "../local"
    source: path
    version: "1.0.0"
sdks:
  dart: ">=2.12.0 <3.0.0"
`}, []string{"pkg:pub/http@0.12.0"}},

		{"Package.resolved v1 e v2", map[string]string{"a/Package.resolved": `{"object":{"pins":[{"package":"swift-nio","repositoryURL":"https://github.com/apple/swift-nio.git","state":{"branch":null,"revision":"r","version":"2.20.0"}}]},"version":1}`,
			"b/Package.resolved": `{"pins":[{"identity":"vapor","kind":"remoteSourceControl","location":"git@github.com:vapor/vapor.git","state":{"revision":"r","version":"4.0.0"}},{"identity":"x","location":"https://github.com/o/x.git","state":{"branch":"main","revision":"r"}}],"version":2}`},
			[]string{"pkg:swift/github.com/apple/swift-nio@2.20.0", "pkg:swift/github.com/vapor/vapor@4.0.0"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := purlsOf(t, tc.files); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v\nwant %v", got, tc.want)
			}
		})
	}
}
