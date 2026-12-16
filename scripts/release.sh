#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
shopt -s globstar
assets=(bin/Xray-linux-64.zip bin/Xray-linux-arm64-v8a.zip)
# One manifest drives verification, staging and packaging, including nested Go packages.
sources=(README.md docs/*.md go.mod domains.example.txt *.go internal/**/*.go scripts/release.sh)
manifest=(xrayctl "${assets[@]}" "${sources[@]}")
if [[ ${1:-} == --update-checksums ]]; then
  sha256sum -b "${manifest[@]}" > SHA256SUMS
  exit 0
fi
# The packaged copy also lists the two compiled executables.
source_list() { grep -vE ' \*bin/xrayctl-linux-(amd64|arm64)$' "$1"; }
sha256sum -b "${manifest[@]}" | diff -u <(source_list SHA256SUMS) -
XRAY_ARCHIVES="$PWD/bin" go test -count=1 -run '^TestPinnedAssets$' ./internal/core
version=$(go run . help | awk 'NR==1 {print $2}')
[[ "$version" =~ ^v[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || exit 1
if [[ ${GITHUB_REF_TYPE:-} == tag && $version != "$GITHUB_REF_NAME" ]]; then
  echo "Git tag does not match CLI version $version" >&2
  exit 1
fi
package=xrayctl-rhel-$version.tar.gz
mkdir -p dist
out=$(cd dist && pwd -P)
stage=$(mktemp -d "$out/.release.XXXXXXXX")
cleanup() {
  if [[ $(cd "$stage" && pwd -P) == "$out"/.release.???????? ]]; then
    rm -rf -- "$stage"
  fi
}
trap cleanup EXIT
root=$stage/xrayctl
mkdir -p "$root"
cp --parents "${manifest[@]}" "$root/"
programs=(xrayctl)
standalone=()
for arch in amd64 arm64; do
  exe=xrayctl-linux-$arch
  (
    export CGO_ENABLED=0 GOOS=linux GOARCH="$arch"
    flags=(-buildvcs=false -trimpath -ldflags="-s -w")
    go build "${flags[@]}" -o "$stage/$exe" .
    go build "${flags[@]}" -tags externalcore -o "$root/bin/$exe" .
  )
  programs+=("bin/$exe")
  standalone+=("$exe" "$exe.sha256")
  (cd "$stage" && sha256sum -b "$exe" > "$exe.sha256")
done
XRAY_BINARIES="$stage" go test -count=1 -run '^TestStandaloneBinaries$' .
(
  cd "$root"
  source_list "$OLDPWD/SHA256SUMS" > SHA256SUMS
  sha256sum -b "${programs[@]:1}" >> SHA256SUMS
  sha256sum --quiet -c SHA256SUMS
)
(
  cd "$stage"
  opts=(--format=ustar --owner=0 --group=0 --numeric-owner --mtime=@0)
  tar "${opts[@]}" --mode=0755 -cf bundle.tar "${programs[@]/#/xrayctl/}"
  files=("${assets[@]}" "${sources[@]}" SHA256SUMS)
  tar "${opts[@]}" --mode=0644 -rf bundle.tar "${files[@]/#/xrayctl/}"
  gzip -n -c bundle.tar > "$package"
  sha256sum -b "$package" > "$package.sha256"
  mkdir check
  tar -xzf "$package" -C check
  (cd check/xrayctl && sha256sum --quiet -c SHA256SUMS)
  mv "$package" "$package.sha256" "${standalone[@]}" "$out/"
)
printf 'dist/%s\n' "$package" "${standalone[@]}"
