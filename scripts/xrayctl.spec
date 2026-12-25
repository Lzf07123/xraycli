# Both inputs are already stripped and verified by the Go release tests.
%global __os_install_post %{nil}
%global _build_id_links none
%global _binary_payload w9.gzdio
%global _buildhost xrayctl.local
%global use_source_date_epoch_as_buildtime 1
%global clamp_mtime_to_source_date_epoch 1

Name:           xrayctl
Version:        %{cli_version}
Release:        %{cli_release}
Summary:        Command-line manager for Xray-core on RHEL-compatible systems
License:        MIT AND Apache-2.0 AND MPL-2.0
URL:            https://github.com/Lzf07123/xrayctl
ExclusiveArch:  x86_64 aarch64
%ifarch x86_64
Source0:        xrayctl-linux-amd64
%else
Source0:        xrayctl-linux-arm64
%endif
Source1:        Xray-core-LICENSE
Source2:        xrayctl.bash
Source3:        _xrayctl
Source4:        xrayctl.fish
Source5:        LICENSE
Requires:       systemd >= 239
Requires:       firewalld
Requires:       ca-certificates
Recommends:     policycoreutils
Recommends:     bash-completion
AutoReqProv:    no

%description
Manage Xray-core nodes on RHEL-compatible Linux. The static executable
includes Xray-core for the target architecture. Installation places the
CLI, license, and shell completion scripts on disk without install
scripts. Use xrayctl plan and xrayctl up to configure a node. Removing
the RPM removes the packaged CLI and completion files while preserving
any node and its state.

%install
install -D -m 0755 "%{SOURCE0}" "%{buildroot}/usr/local/bin/xrayctl"
install -D -m 0644 "%{SOURCE1}" "%{buildroot}/usr/share/licenses/xrayctl/Xray-core-LICENSE"
install -D -m 0644 "%{SOURCE5}" "%{buildroot}/usr/share/licenses/xrayctl/LICENSE"
install -D -m 0644 "%{SOURCE2}" "%{buildroot}/usr/share/bash-completion/completions/xrayctl"
install -D -m 0644 "%{SOURCE3}" "%{buildroot}/usr/share/zsh/site-functions/_xrayctl"
install -D -m 0644 "%{SOURCE4}" "%{buildroot}/usr/share/fish/vendor_completions.d/xrayctl.fish"

%files
%defattr(-,root,root,-)
/usr/local/bin/xrayctl
%dir /usr/share/licenses/xrayctl
%license /usr/share/licenses/xrayctl/Xray-core-LICENSE
%license /usr/share/licenses/xrayctl/LICENSE
/usr/share/bash-completion/completions/xrayctl
/usr/share/zsh/site-functions/_xrayctl
/usr/share/fish/vendor_completions.d/xrayctl.fish
