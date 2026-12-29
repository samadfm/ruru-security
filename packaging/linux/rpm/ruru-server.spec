# SPDX-License-Identifier: AGPL-3.0-only
Name:           ruru-server
Version:        %{?_version:%{_version}}%{!?_version:0.1.0}
Release:        1%{?dist}
Summary:        Self-hosted Ruru SMB security management server
License:        AGPL-3.0-only
URL:            https://ruru.local

%description
Self-hosted Ruru SMB security management server serving the Svelte console
(LAN port 9443) and the mutual-TLS agent sync gateway (port 8443).

%install
install -D -m 0755 %{_sourcedir}/ruru-server %{buildroot}/usr/bin/ruru-server
install -D -m 0644 %{_sourcedir}/ruru-server.service %{buildroot}/usr/lib/systemd/system/ruru-server.service
install -d -m 0750 %{buildroot}/var/lib/ruru
install -d -m 0750 %{buildroot}/etc/ruru

%pre
getent group ruru >/dev/null || groupadd -r ruru
getent passwd ruru >/dev/null || useradd -r -g ruru -d /var/lib/ruru -s /sbin/nologin ruru

%post
%systemd_post ruru-server.service

%preun
%systemd_preun ruru-server.service

%files
/usr/bin/ruru-server
/usr/lib/systemd/system/ruru-server.service
%dir %attr(0750,ruru,ruru) /var/lib/ruru
%dir %attr(0750,root,ruru) /etc/ruru
