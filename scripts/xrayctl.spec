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
License:        LicenseRef-xrayctl AND MPL-2.0
URL:            https://github.com/Lzf07123/xrayctl
ExclusiveArch:  x86_64 aarch64
%ifarch x86_64
Source0:        xrayctl-linux-amd64
%else
Source0:        xrayctl-linux-arm64
%endif
Source1:        Xray-core-LICENSE
Requires:       systemd >= 239
Requires:       firewalld
Requires:       ca-certificates
Recommends:     policycoreutils
AutoReqProv:    no

%description
Manage Xray-core nodes on RHEL-compatible Linux. The static executable
includes Xray-core for the target architecture. Installation only
places the CLI and license on disk. Use xrayctl plan and xrayctl up to
configure a node. Removing the RPM preserves any node and its state.

%install
install -D -m 0755 "%{SOURCE0}" "%{buildroot}/usr/local/bin/xrayctl"
install -D -m 0644 "%{SOURCE1}" "%{buildroot}/usr/share/licenses/xrayctl/Xray-core-LICENSE"

%files
%defattr(-,root,root,-)
/usr/local/bin/xrayctl
%dir /usr/share/licenses/xrayctl
%license /usr/share/licenses/xrayctl/Xray-core-LICENSE
