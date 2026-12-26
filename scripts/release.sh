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
version_line=$(go run . version)
version=$(awk '{print $2}' <<< "$version_line")
core_version=$(awk '{gsub(/[()]/, "", $4); print $4}' <<< "$version_line")
[[ "$version" =~ ^v[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || exit 1
[[ "$core_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
if [[ ${GITHUB_REF_TYPE:-} == tag && $version != "$GITHUB_REF_NAME" ]]; then
  echo "Git tag does not match CLI version $version" >&2
  exit 1
fi
package=xrayctl-rhel-$version.tar.gz
sbom=xrayctl-sbom-$version.spdx.json
release_sums=xrayctl-$version-SHA256SUMS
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
build_number=${GITHUB_RUN_NUMBER:-dev}
commit=${GITHUB_SHA:-unknown}
if [[ $commit == unknown && -e .git ]] && command -v git >/dev/null; then
  commit=$(git rev-parse --verify HEAD)
fi
[[ $build_number == dev || $build_number =~ ^[1-9][0-9]{0,18}$ ]]
[[ $commit == unknown || $commit =~ ^[a-f0-9]{40}$ || $commit =~ ^[a-f0-9]{64}$ ]]
ldflags="-s -w -X xrayctl/internal/app.buildNumber=$build_number -X xrayctl/internal/app.gitCommit=$commit"
for arch in amd64 arm64; do
  exe=xrayctl-linux-$arch
  (
    export CGO_ENABLED=0 GOOS=linux GOARCH="$arch"
    flags=(-buildvcs=false -trimpath -ldflags="$ldflags")
    go build "${flags[@]}" -o "$stage/$exe" .
    go build "${flags[@]}" -tags externalcore -o "$root/bin/$exe" .
  )
  programs+=("bin/$exe")
  downloads+=("$exe" "$exe.sha256")
  (cd "$stage" && sha256sum -b "$exe" > "$exe.sha256")
done
XRAY_BINARIES="$stage" go test -count=1 -run '^TestStandaloneBinaries$' .

# Keep RPM build, SBOM and file timestamps stable on retries of the same run.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(stat -c %Y SHA256SUMS)}"
sbom_created=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)
go_toolchain=$(go env GOVERSION)
yaml_version=$(go list -m -f '{{.Version}}' gopkg.in/yaml.v3)
amd64_zip_sha=$(sha256sum -b bin/Xray-linux-64.zip | awk '{print $1}')
arm64_zip_sha=$(sha256sum -b bin/Xray-linux-arm64-v8a.zip | awk '{print $1}')
amd64_elf_sha=$(unzip -p bin/Xray-linux-64.zip xray | sha256sum -b | awk '{print $1}')
arm64_elf_sha=$(unzip -p bin/Xray-linux-arm64-v8a.zip xray | sha256sum -b | awk '{print $1}')
amd64_cli_sha=$(awk '{print $1}' "$stage/xrayctl-linux-amd64.sha256")
arm64_cli_sha=$(awk '{print $1}' "$stage/xrayctl-linux-arm64.sha256")

cat > "$stage/$sbom" <<EOF
{
  "spdxVersion": "SPDX-2.3",
  "dataLicense": "CC0-1.0",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "xrayctl-${version}",
  "documentNamespace": "https://github.com/Lzf07123/xrayctl/releases/tag/${version}#spdx",
  "creationInfo": {
    "created": "${sbom_created}",
    "creators": [
      "Tool: xrayctl-release-sh",
      "Tool: ${go_toolchain}"
    ]
  },
  "packages": [
    {
      "SPDXID": "SPDXRef-Package-xrayctl",
      "name": "xrayctl",
      "versionInfo": "${version}",
      "downloadLocation": "https://github.com/Lzf07123/xrayctl",
      "filesAnalyzed": false,
      "licenseConcluded": "MIT",
      "checksums": [
        {"algorithm": "SHA256", "checksumValue": "${amd64_cli_sha}"}
      ]
    },
    {
      "SPDXID": "SPDXRef-Package-xrayctl-arm64",
      "name": "xrayctl-linux-arm64",
      "versionInfo": "${version}",
      "downloadLocation": "https://github.com/Lzf07123/xrayctl",
      "filesAnalyzed": false,
      "licenseConcluded": "MIT",
      "checksums": [
        {"algorithm": "SHA256", "checksumValue": "${arm64_cli_sha}"}
      ]
    },
    {
      "SPDXID": "SPDXRef-Package-yaml-v3",
      "name": "gopkg.in/yaml.v3",
      "versionInfo": "${yaml_version}",
      "downloadLocation": "https://pkg.go.dev/gopkg.in/yaml.v3@${yaml_version}",
      "filesAnalyzed": false,
      "licenseConcluded": "Apache-2.0 AND MIT"
    },
    {
      "SPDXID": "SPDXRef-Package-xray-core-amd64",
      "name": "XTLS/Xray-core (linux/amd64)",
      "versionInfo": "v${core_version}",
      "downloadLocation": "https://github.com/XTLS/Xray-core/releases/download/v${core_version}/Xray-linux-64.zip",
      "filesAnalyzed": false,
      "licenseConcluded": "MPL-2.0",
      "comment": "extracted-elf-sha256=${amd64_elf_sha}",
      "checksums": [
        {"algorithm": "SHA256", "checksumValue": "${amd64_zip_sha}"}
      ]
    },
    {
      "SPDXID": "SPDXRef-Package-xray-core-arm64",
      "name": "XTLS/Xray-core (linux/arm64)",
      "versionInfo": "v${core_version}",
      "downloadLocation": "https://github.com/XTLS/Xray-core/releases/download/v${core_version}/Xray-linux-arm64-v8a.zip",
      "filesAnalyzed": false,
      "licenseConcluded": "MPL-2.0",
      "comment": "extracted-elf-sha256=${arm64_elf_sha}",
      "checksums": [
        {"algorithm": "SHA256", "checksumValue": "${arm64_zip_sha}"}
      ]
    }
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package-xrayctl"},
    {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package-xrayctl-arm64"},
    {"spdxElementId": "SPDXRef-Package-xrayctl", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Package-yaml-v3"},
    {"spdxElementId": "SPDXRef-Package-xrayctl", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-Package-xray-core-amd64"},
    {"spdxElementId": "SPDXRef-Package-xrayctl-arm64", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Package-yaml-v3"},
    {"spdxElementId": "SPDXRef-Package-xrayctl-arm64", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-Package-xray-core-arm64"}
  ]
}
EOF
(cd "$stage" && sha256sum -b "$sbom" > "$sbom.sha256")
downloads+=("$sbom" "$sbom.sha256")

if [[ ${1:-} == --rpm ]]; then
  rpm_version=${version#v}
  release=${GITHUB_RUN_NUMBER:-1}
  [[ $release =~ ^[1-9][0-9]*$ ]]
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
      if [[ -n ${GPG_KEY_ID:-} ]]; then
        rpmsign --define "_gpg_name $GPG_KEY_ID" --addsign "$rpm"
      fi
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

  # Build consolidated release checksum manifest (and optional detached GPG signature).
  manifest_items=("$package")
  for item in "${downloads[@]}"; do
    if [[ $item != *.sha256 ]]; then
      manifest_items+=("$item")
    fi
  done
  sha256sum -b "${manifest_items[@]}" > "$release_sums"
  sha256sum --quiet -c "$release_sums"
  extra_downloads=("$release_sums")
  if [[ -n ${GPG_KEY_ID:-} ]]; then
    gpg --batch --yes --armor --local-user "$GPG_KEY_ID" --detach-sign --output "$release_sums.asc" "$release_sums"
    gpg --verify "$release_sums.asc" "$release_sums"
    extra_downloads+=("$release_sums.asc")
  fi

  mv "$package" "$package.sha256" "${downloads[@]}" "${extra_downloads[@]}" "$out/"
)
out_files=("$package" "$package.sha256" "${downloads[@]}" "$release_sums")
if [[ -n ${GPG_KEY_ID:-} ]]; then
  out_files+=("$release_sums.asc")
fi
printf 'dist/%s\n' "${out_files[@]}"
