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

# Python sources (installed into the venv by the post scriptlet).
cp -a pillar %{buildroot}%{_prefix}/lib/pillar/pillar
# pillar_common holds the frozen signed-bundle schema shared with the hub.
# pyproject.toml packages it, so it must be installed too or `pip install`
# of the tree fails (and hub mode cannot work) from an RPM install.
cp -a pillar_common %{buildroot}%{_prefix}/lib/pillar/pillar_common
# The WAF rule pack. The C extension reads a line-format file that is generated
# from this JSON, and without the pack the generation step has nothing to
# convert: the extension is then loaded, defines the shared WAF functions with
# no rules, and the sensor's function_exists guard skips its own implementation,
# so the WAF silently matches nothing. Verified on a real host: an install
# without this file reports pillar_waf_rules_count() == 0.
install -d %{buildroot}%{_prefix}/lib/pillar/waf/rules
install -m 0644 waf/rules/builtin.json \
    %{buildroot}%{_prefix}/lib/pillar/waf/rules/builtin.json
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

# Environment file template (installed as a real, noreplace config file).
# 0640 root:pillar: the watcher and API run as the pillar user and must
# be able to read their own configuration.
install -m 0640 deploy/config/pillar.env.example %{buildroot}%{_sysconfdir}/pillar/pillar.env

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
    # Two things must be right here or the install silently produces an agent
    # that cannot start:
    #   * the source tree lives at /usr/lib/pillar (the install section above
    #     puts it there), not under /opt/pillar/lib -- an earlier version of
    #     this line pointed at a path that never existed;
    #   * extras cannot be appended to a bare path ("/path[api,yara]" is parsed
    #     as a filename). Either quote it as a PEP 508 directory requirement or
    #     cd in and use ".[extras]". The latter is used here.
    # NOTE: never write a bare percent-install token in these comments -- rpm
    # treats a leading '%' as the start of a new section even inside one.
    # The `hub` extra is included so pillar_common (the signed-bundle schema)
    # imports out of the box; without cryptography/zstandard an RPM install
    # cannot even import it, and hub mode is dead on arrival.
    (
        cd /usr/lib/pillar 2>/dev/null &&
        /opt/pillar/venv/bin/pip install --quiet --upgrade '.[api,yara,hub]'
    ) >/dev/null 2>&1 || \
        echo "pillar: warning: pip install failed; run: cd /usr/lib/pillar && /opt/pillar/venv/bin/pip install '.[api,yara,hub]'" >&2
fi

# Generate the API bearer token on first install.
#
# The API fails closed without one, so an RPM install that leaves it empty
# produces a unit that crash-loops with "PILLAR_API_TOKEN is not set" and a WHM
# page that can only say "agent unreachable". install.sh does this; the package
# must too, or the two install paths disagree about what "installed" means.
if [ -f /etc/pillar/pillar.env ]; then
    # Normalise line endings before touching values. An env file with CRLF
    # gives every value a trailing carriage return: a 43-character token
    # becomes 44 and the API refuses to start, because what it reads never
    # equals what was configured.
    if grep -q "$(printf '\r')" /etc/pillar/pillar.env 2>/dev/null; then
        sed -i 's/\r$//' /etc/pillar/pillar.env
    fi
    if ! grep -q '^PILLAR_API_TOKEN=.\+' /etc/pillar/pillar.env 2>/dev/null; then
        _tok=$(head -c 48 /dev/urandom | base64 | tr -d '\n=+/' | cut -c1-43)
        if [ -n "$_tok" ]; then
            if grep -q '^PILLAR_API_TOKEN=' /etc/pillar/pillar.env 2>/dev/null; then
                sed -i "s|^PILLAR_API_TOKEN=.*|PILLAR_API_TOKEN=$_tok|" /etc/pillar/pillar.env
            else
                printf 'PILLAR_API_TOKEN=%s\n' "$_tok" >> /etc/pillar/pillar.env
            fi
        fi
        chown root:pillar /etc/pillar/pillar.env 2>/dev/null || true
        chmod 0640 /etc/pillar/pillar.env 2>/dev/null || true
    fi
fi

# RPM installs /etc/pillar/pillar.env itself (noreplace config); only
# re-assert ownership/mode in case an older copy had different permissions.
chown root:pillar /etc/pillar/pillar.env 2>/dev/null || true
chmod 0640 /etc/pillar/pillar.env 2>/dev/null || true

systemd-tmpfiles --create /usr/lib/tmpfiles.d/pillar.conf >/dev/null 2>&1 || true
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable pillar.target >/dev/null 2>&1 || true
systemctl enable pillar-intel.timer >/dev/null 2>&1 || true
# The helper is the only writer under /home; it creates the socket the
# unprivileged watcher and API delegate remediation to.
systemctl enable pillar-remediate.service >/dev/null 2>&1 || true
systemctl enable pillar-watch.service >/dev/null 2>&1 || true

# --- state directory ownership ---
# pillar-remediate.service runs as root and starts first (it owns the socket),
# so it creates /var/lib/pillar/pillar.db as root. The watcher and API run as
# the unprivileged `pillar` user and cannot write a root-owned database, which
# surfaces as "/findings and /intel return 503, intel cache unavailable".
# Everything in the state dir belongs to pillar:pillar except the socket,
# which must stay root:pillar 0660 so clients can reach a more privileged
# process.
if [ -d /var/lib/pillar ]; then
    chown -R pillar:pillar /var/lib/pillar 2>/dev/null || true
    chmod 0750 /var/lib/pillar 2>/dev/null || true
    # The findings database is shared by all three units: owned by the service
    # user, group-writable so a root helper (Group=pillar, UMask=0002) and the
    # unprivileged watcher can both write it.
    find /var/lib/pillar -maxdepth 1 -name '*.db' -exec chown pillar:pillar {} + 2>/dev/null || true
    find /var/lib/pillar -maxdepth 1 -name '*.db' -exec chmod 0664 {} + 2>/dev/null || true
    if [ -S /var/lib/pillar/remediate.sock ]; then
        chown root:pillar /var/lib/pillar/remediate.sock 2>/dev/null || true
        chmod 0660 /var/lib/pillar/remediate.sock 2>/dev/null || true
    fi
fi

# The venv must be readable by the service user as well.
chown -R root:pillar /opt/pillar/venv 2>/dev/null || true
chmod -R g+rX /opt/pillar/venv 2>/dev/null || true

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
%{_prefix}/lib/pillar/pillar_common
%{_prefix}/lib/pillar/waf/rules/builtin.json
%attr(0644,root,root) %{_prefix}/lib/pillar/deploy/config/pillar.env.example

%attr(0644,root,root) %{_unitdir}/pillar-intel.service
%attr(0644,root,root) %{_unitdir}/pillar-intel.timer
%attr(0644,root,root) %{_unitdir}/pillar-api.service
%attr(0644,root,root) %{_unitdir}/pillar-remediate.service
%attr(0644,root,root) %{_unitdir}/pillar-watch.service
%attr(0644,root,root) %{_unitdir}/pillar.target

%attr(0644,root,root) %{_sysconfdir}/logrotate.d/pillar
%attr(0644,root,root) %{_tmpfilesdir}/pillar.conf

%config(noreplace) %attr(0640,root,pillar) %{_sysconfdir}/pillar/pillar.env

%dir %attr(0750,pillar,pillar) %{_localstatedir}/lib/pillar
%dir %attr(0750,pillar,pillar) %{_localstatedir}/log/pillar
%dir %attr(0750,root,pillar) %{_sysconfdir}/pillar

%changelog
* Thu Nov 27 2026 Pillar Maintainers <maintainers@pillar.invalid> - 0.1.0-1
- Initial package: agent, systemd units, logrotate, tmpfiles.
