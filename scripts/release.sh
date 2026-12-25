#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
shopt -s globstar
assets=(bin/Xray-linux-64.zip bin/Xray-linux-arm64-v8a.zip)
# One manifest drives verification, staging and packaging, including nested Go packages.
sources=(README.md LICENSE docs/*.md go.mod go.sum domains.example.txt cluster.example.yaml substore.secret.example.yaml *.go internal/**/*.go scripts/release.sh scripts/xrayctl.spec)
manifest=(xrayctl "${assets[@]}" "${sources[@]}")
if [[ ${1:-} == --update-checksums ]]; then
  sha256sum -b "${manifest[@]}" > SHA256SUMS
  exit 0
fi
# The packaged copy also lists the two compiled executables.
source_list() { grep -vE ' \*bin/xrayctl-linux-(amd64|arm64)$' "$1"; }
sha256sum -b "${manifest[@]}" | diff -u <(source_list SHA256SUMS) -
XRAY_ARCHIVES="$PWD/bin" go test -count=1 -run '^TestPinnedAssets$' ./internal/core
version=$(go run . version | awk 'NR==1 {print $2}')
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
downloads=()
for arch in amd64 arm64; do
  exe=xrayctl-linux-$arch
  (
    export CGO_ENABLED=0 GOOS=linux GOARCH="$arch"
    flags=(-buildvcs=false -trimpath -ldflags="-s -w")
    go build "${flags[@]}" -o "$stage/$exe" .
    go build "${flags[@]}" -tags externalcore -o "$root/bin/$exe" .
  )
  programs+=("bin/$exe")
  downloads+=("$exe" "$exe.sha256")
  (cd "$stage" && sha256sum -b "$exe" > "$exe.sha256")
done
XRAY_BINARIES="$stage" go test -count=1 -run '^TestStandaloneBinaries$' .
if [[ ${1:-} == --rpm ]]; then
  rpm_version=${version#v}
  release=${GITHUB_RUN_NUMBER:-1}
  [[ $release =~ ^[1-9][0-9]*$ ]]
  # Keep RPM build and file timestamps stable on retries of the same run.
  export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(stat -c %Y SHA256SUMS)}"
  unzip -p "${assets[0]}" LICENSE > "$stage/Xray-core-LICENSE"
  unzip -p "${assets[1]}" LICENSE | cmp - "$stage/Xray-core-LICENSE"
  cp LICENSE "$stage/LICENSE"
  go run -tags externalcore . completion bash > "$stage/xrayctl.bash"
  go run -tags externalcore . completion zsh > "$stage/_xrayctl"
  go run -tags externalcore . completion fish > "$stage/xrayctl.fish"
  bash -n "$stage/xrayctl.bash"
  if command -v zsh >/dev/null 2>&1; then zsh -n "$stage/_xrayctl"; fi
  if command -v fish >/dev/null 2>&1; then fish -n "$stage/xrayctl.fish"; fi
  for cpu in x86_64 aarch64; do
    arch=amd64
    if [[ $cpu == aarch64 ]]; then arch=arm64; fi
    rpm="xrayctl-$rpm_version-$release.$cpu.rpm"
    rpmbuild -bb --quiet --target "$cpu" \
      --define "_topdir $stage/rpmbuild" --define "_sourcedir $stage" \
      --define "cli_version $rpm_version" --define "cli_release $release" \
      scripts/xrayctl.spec
    mv "$stage/rpmbuild/RPMS/$cpu/$rpm" "$stage/$rpm"
    (
      cd "$stage"
      rpmkeys --checksig "$rpm"
      [[ $(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' "$rpm") == "$rpm" ]]
      [[ -z $(rpm -qp --scripts "$rpm") ]]
      rpm2cpio "$rpm" | cpio --quiet -i --to-stdout ./usr/local/bin/xrayctl | cmp - "xrayctl-linux-$arch"
      rpm2cpio "$rpm" | cpio --quiet -i --to-stdout ./usr/share/licenses/xrayctl/LICENSE | cmp - LICENSE
      rpm2cpio "$rpm" | cpio --quiet -i --to-stdout ./usr/share/bash-completion/completions/xrayctl | cmp - xrayctl.bash
      rpm2cpio "$rpm" | cpio --quiet -i --to-stdout ./usr/share/zsh/site-functions/_xrayctl | cmp - _xrayctl
      rpm2cpio "$rpm" | cpio --quiet -i --to-stdout ./usr/share/fish/vendor_completions.d/xrayctl.fish | cmp - xrayctl.fish
      sha256sum -b "$rpm" > "$rpm.sha256"
    )
    downloads+=("$rpm" "$rpm.sha256")
  done
fi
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
  mv "$package" "$package.sha256" "${downloads[@]}" "$out/"
)
printf 'dist/%s\n' "$package" "${downloads[@]}"
