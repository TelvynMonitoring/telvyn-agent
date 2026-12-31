#!/usr/bin/env bash
# Gera os pacotes do telvyn-scan (CLI de SCA e SAST) para as plataformas suportadas.
# Uso: scripts/release-scan.sh X.Y.Z      (sem o prefixo "scan-v")
# Saída: dist-scan/telvyn-scan-vX.Y.Z-<os>-<arch>.tar.gz e dist-scan/SHA256SUMS
#
# O CLI é Go puro (sem CGO, sem eBPF, sem proto), então compila de qualquer máquina para qualquer destino.
set -euo pipefail

version="${1:-}"
if ! printf '%s' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "uso: $0 X.Y.Z (recebi '$version')" >&2
  exit 2
fi

# A versão que o CLI reporta e grava no SARIF é a constante do código; a tag tem de bater com ela.
declared="$(sed -n 's/^[[:space:]]*ToolVersion[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' internal/scan/sarif.go)"
if [ "$declared" != "$version" ]; then
  echo "a tag pede $version, mas internal/scan/sarif.go declara ToolVersion=$declared: ajuste um dos dois" >&2
  exit 2
fi

targets="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64"
out="dist-scan"
rm -rf "$out"
mkdir -p "$out"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

for target in $targets; do
  os="${target%/*}"
  arch="${target#*/}"
  bin="telvyn-scan"
  [ "$os" = "windows" ] && bin="telvyn-scan.exe"
  dir="$stage/$os-$arch"
  mkdir -p "$dir"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -buildvcs=false -trimpath -ldflags "-s -w" -o "$dir/$bin" ./cmd/telvyn-scan
  tar -C "$dir" -czf "$out/telvyn-scan-v$version-$os-$arch.tar.gz" "$bin"
  echo "ok  $os/$arch"
done

(cd "$out" && sha256sum ./*.tar.gz | sed 's# \./# #' > SHA256SUMS)
echo "pacotes em $out/:"
ls -1 "$out"
