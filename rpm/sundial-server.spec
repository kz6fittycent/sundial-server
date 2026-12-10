# Fedora RPM, published on GitHub Releases. Build: tools/rpm-build.sh (Fedora LXD
# container). Source0 is the tarball from tools/deb-source.sh: the source tree plus
# vendor/ with every Rust crate, so the build needs no network.
%global debug_package %{nil}

Name:           sundial-server
Version:        0.3.1
Release:        1%{?dist}
Summary:        Manage Sundial screen time limits from anywhere
License:        GPL-3.0-or-later
URL:            https://github.com/kz6fittycent/sundial-server
Source0:        %{name}_%{version}.orig.tar.xz

BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  gcc
BuildRequires:  systemd-rpm-macros
Requires:       systemd

%description
The optional parent server for Sundial, which sets screen time limits on Linux
computers. The kid's computer connects out to this server, so parents can see
time left and activity, give or take time, lock, and change hours from a web
page, wherever the kid is. Limits keep working when the server can't be reached.

After installing, open https://<this computer>:8461/ in a browser on the home
network and set up the parents. If a firewall is on, open TCP port 8461.

%prep
%autosetup -n %{name}-%{version}

%build
export CARGO_HOME=$PWD/.cargo-home
mkdir -p "$CARGO_HOME"
sed "s|^directory = \"vendor\"|directory = \"$PWD/vendor\"|" .cargo-vendor.toml > "$CARGO_HOME/config.toml"
cargo build --release --offline --locked

%check
export CARGO_HOME=$PWD/.cargo-home
cargo test --release --offline --locked

%install
install -D -m 0755 target/release/sundial-server %{buildroot}%{_bindir}/sundial-server
install -d %{buildroot}%{_unitdir}
# Same unit as debian/sundial-server.service (debian/ is not in the tarball).
cat > %{buildroot}%{_unitdir}/sundial-server.service <<'UNIT'
[Unit]
Description=Sundial Server (parent web page for Sundial computers)
Documentation=https://github.com/kz6fittycent/sundial-server/wiki
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/sundial-server run
Restart=always
RestartSec=5
StateDirectory=sundial-server
StateDirectoryMode=0700
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT

%post
if [ "$1" -eq 1 ]; then
	systemctl enable --now sundial-server.service >/dev/null 2>&1 || :
fi

%preun
%systemd_preun sundial-server.service

%postun
%systemd_postun_with_restart sundial-server.service

%files
%license LICENSE
%doc README.md
%{_bindir}/sundial-server
%{_unitdir}/sundial-server.service

%changelog
* Thu Dec 10 2026 kz6fittycent <jimmy.tigert@gmail.com> - 0.3.1-1
- First RPM release.
