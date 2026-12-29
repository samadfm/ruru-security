# SPDX-License-Identifier: AGPL-3.0-only
Name:           ruru-agent
Version:        %{?_version:%{_version}}%{!?_version:0.1.0}
Release:        1%{?dist}
Summary:        Lightweight Ruru security endpoint agent
License:        AGPL-3.0-only
URL:            https://ruru.local

%description
Lightweight endpoint security agent enforcing a 150 MiB memory cap and
communicating with a self-hosted Ruru Server over mutual TLS.

%install
install -D -m 0755 %{_sourcedir}/ruru-agent %{buildroot}/usr/bin/ruru-agent
install -D -m 0755 %{_sourcedir}/ruru-agent-updater %{buildroot}/usr/bin/ruru-agent-updater
install -D -m 0644 %{_sourcedir}/ruru-agent.service %{buildroot}/usr/lib/systemd/system/ruru-agent.service
install -d -m 0700 %{buildroot}/var/lib/ruru-agent

%post
%systemd_post ruru-agent.service

%preun
%systemd_preun ruru-agent.service

%files
/usr/bin/ruru-agent
/usr/bin/ruru-agent-updater
/usr/lib/systemd/system/ruru-agent.service
%dir %attr(0700,root,root) /var/lib/ruru-agent
