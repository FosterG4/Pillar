%global debug_package %{nil}
%global _build_id_links none

Name:           pillar
Version:        0.1.0
Release:        1%{?dist}
Summary:        Antimalware and WAF platform for cPanel hosting servers

License:        Apache-2.0
URL:            https://github.com/FosterG4/Pillar
Source0:        %{name}-%{version}.tar.gz

BuildArch:      noarch
Requires:       python3 >= 3.11
Requires:       systemd
Requires:       logrotate
Requires(pre):  shadow-utils

%description
Pillar detects and remediates website malware on cPanel hosting servers using
free crowd-sourced threat intelligence (MalwareBazaar, AlienVault OTX, YARAify,
URLhaus) plus YARA rules, behaviour heuristics and a machine-learning WAF.

This package installs the agent, its systemd units (intel sync timer, local
REST API, real-time file watcher, privileged remediation helper), logrotate
and tmpfiles configuration.

The WAF PHP sensor is a separate PHP extension built against EasyApache 4; see
waf/ext/README.md.

%prep
%setup -q

%build
# Nothing to compile: the agent is pure Python and the wheel is built at
# install time into /opt/pillar/venv.

%install
install -d %{buildroot}%{_prefix}/lib/pillar
install -d %{buildroot}%{_prefix}/lib/pillar/bin
install -d %{buildroot}%{_unitdir}
install -d %{buildroot}%{_tmpfilesdir}
install -d %{buildroot}%{_sysconfdir}/logrotate.d
install -d %{buildroot}%{_sysconfdir}/pillar
install -d %{buildroot}%{_localstatedir}/lib/pillar
install -d %{buildroot}%{_localstatedir}/log/pillar

# Python sources (installed into the venv by %post).
cp -a pillar %{buildroot}%{_prefix}/lib/pillar/pillar
cp -a pyproject.toml README.md %{buildroot}%{_prefix}/lib/pillar/
install -d %{buildroot}%{_prefix}/lib/pillar/deploy/config
install -m 0644 deploy/config/pillar.env.example \
    %{buildroot}%{_prefix}/lib/pillar/deploy/config/pillar.env.example


# systemd units.
install -m 0644 deploy/systemd/pillar-intel.service     %{buildroot}%{_unitdir}/
install -m 0644 deploy/systemd/pillar-intel.timer       %{buildroot}%{_unitdir}/
install -m 0644 deploy/systemd/pillar-api.service       %{buildroot}%{_unitdir}/
install -m 0644 deploy/systemd/pillar-remediate.service %{buildroot}%{_unitdir}/
install -m 0644 deploy/systemd/pillar-watch.service     %{buildroot}%{_unitdir}/
install -m 0644 deploy/systemd/pillar.target            %{buildroot}%{_unitdir}/

# logrotate + tmpfiles.
install -m 0644 deploy/logrotate/pillar      %{buildroot}%{_sysconfdir}/logrotate.d/pillar
install -m 0644 deploy/tmpfiles/pillar.conf  %{buildroot}%{_tmpfilesdir}/pillar.conf

# Environment file template (installed as a real file, %config(noreplace)).
install -m 0600 deploy/config/pillar.env.example %{buildroot}%{_sysconfdir}/pillar/pillar.env

%pre
getent group pillar >/dev/null 2>&1 || groupadd -r pillar
getent passwd pillar >/dev/null 2>&1 || \
    useradd -r -g pillar -d /var/lib/pillar -s /sbin/nologin \
            -c "Pillar antimalware" pillar
exit 0

%post
# Build the venv and install the agent. Failure here is not fatal for the
# package transaction: the units simply will not start until it is fixed.
if [ -x /usr/bin/python3 ]; then
    /usr/bin/python3 -m venv /opt/pillar/venv >/dev/null 2>&1 || true
    /opt/pillar/venv/bin/pip install --quiet --upgrade \
        "/opt/pillar/lib/pillar[api,yara]" >/dev/null 2>&1 || \
        echo "pillar: warning: pip install failed; run: /opt/pillar/venv/bin/pip install '/opt/pillar/lib/pillar[api,yara]'" >&2
fi

# RPM installs /etc/pillar/pillar.env itself (%config(noreplace)); only
# re-assert ownership/mode in case an older copy had different permissions.
chown root:pillar /etc/pillar/pillar.env 2>/dev/null || true
chmod 0600 /etc/pillar/pillar.env 2>/dev/null || true

systemd-tmpfiles --create /usr/lib/tmpfiles.d/pillar.conf >/dev/null 2>&1 || true
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable pillar.target >/dev/null 2>&1 || true
systemctl enable pillar-intel.timer >/dev/null 2>&1 || true
# The helper is the only writer under /home; it creates the socket the
# unprivileged watcher and API delegate remediation to.
systemctl enable pillar-remediate.service >/dev/null 2>&1 || true
systemctl enable pillar-watch.service >/dev/null 2>&1 || true
exit 0

%preun
if [ "$1" -eq 0 ]; then
    systemctl disable --now pillar.target >/dev/null 2>&1 || true
    systemctl disable --now pillar-intel.timer >/dev/null 2>&1 || true
    systemctl disable --now pillar-watch.service >/dev/null 2>&1 || true
    systemctl disable --now pillar-remediate.service >/dev/null 2>&1 || true
    systemctl disable --now pillar-api.service >/dev/null 2>&1 || true
fi
exit 0

%postun
systemctl daemon-reload >/dev/null 2>&1 || true
if [ "$1" -eq 0 ]; then
    # Full removal: drop the venv but keep /etc/pillar and /var/lib/pillar
    # (API keys and the quarantine vault belong to the operator).
    rm -rf /opt/pillar/venv
fi
exit 0

%files
%dir %{_prefix}/lib/pillar
%dir %{_prefix}/lib/pillar/bin
%{_prefix}/lib/pillar/pyproject.toml
%{_prefix}/lib/pillar/README.md
%{_prefix}/lib/pillar/pillar
%attr(0644,root,root) %{_prefix}/lib/pillar/deploy/config/pillar.env.example

%attr(0644,root,root) %{_unitdir}/pillar-intel.service
%attr(0644,root,root) %{_unitdir}/pillar-intel.timer
%attr(0644,root,root) %{_unitdir}/pillar-api.service
%attr(0644,root,root) %{_unitdir}/pillar-remediate.service
%attr(0644,root,root) %{_unitdir}/pillar-watch.service
%attr(0644,root,root) %{_unitdir}/pillar.target

%attr(0644,root,root) %{_sysconfdir}/logrotate.d/pillar
%attr(0644,root,root) %{_tmpfilesdir}/pillar.conf

%config(noreplace) %attr(0600,root,pillar) %{_sysconfdir}/pillar/pillar.env

%dir %attr(0750,pillar,pillar) %{_localstatedir}/lib/pillar
%dir %attr(0750,pillar,pillar) %{_localstatedir}/log/pillar
%dir %attr(0750,root,pillar) %{_sysconfdir}/pillar

%changelog
* Thu Nov 27 2026 Pillar Maintainers <maintainers@pillar.invalid> - 0.1.0-1
- Initial package: agent, systemd units, logrotate, tmpfiles.
