#!/bin/sh
# Installs a guardpm release binary, after checking its SHA-256.
#
#   GUARDPM_VERSION  the release to install, e.g. v0.1.0 (default: the latest)
#   GUARDPM_BIN_DIR  where to put it (default: /usr/local/bin, so that
#                    `sudo guardpm setup` finds it)
set -eu

version=${GUARDPM_VERSION:-latest}
bin_dir=${GUARDPM_BIN_DIR:-/usr/local/bin}
releases=${GUARDPM_RELEASES_URL:-https://github.com/yashraghav25/guardpm/releases}

die() {
	echo "guardpm install: $*" >&2
	exit 1
}

[ "$(uname -s)" = Linux ] || die "guardpm runs on Linux only (on Windows, inside WSL2)"
case $(uname -m) in
x86_64 | amd64) asset=guardpm-linux-amd64 ;;
*) die "there's no release binary for $(uname -m): build it from source (see the README)" ;;
esac
for tool in curl sha256sum; do
	command -v "$tool" >/dev/null || die "needs $tool"
done

if [ "$version" = latest ]; then
	from=$releases/latest/download
else
	from=$releases/download/$version
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "Downloading $asset ($version)"
for file in "$asset" SHA256SUMS; do
	curl -fsSL --connect-timeout 10 --retry 5 -o "$tmp/$file" "$from/$file" || die "couldn't download $from/$file"
done
grep " $asset\$" "$tmp/SHA256SUMS" >"$tmp/expected" || die "SHA256SUMS doesn't list $asset"
(cd "$tmp" && sha256sum -c expected >/dev/null 2>&1) || die "$asset doesn't match its SHA-256: nothing was installed"

if [ -d "$bin_dir" ] && [ -w "$bin_dir" ]; then
	install -m 0755 "$tmp/$asset" "$bin_dir/guardpm"
else
	echo "Installing to $bin_dir needs sudo"
	sudo install -D -m 0755 "$tmp/$asset" "$bin_dir/guardpm"
fi
echo "Installed $("$bin_dir/guardpm" version) to $bin_dir/guardpm"

command -v bwrap >/dev/null || echo "Next: install bubblewrap, e.g. sudo apt install bubblewrap"
if [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null)" = 1 ] && [ ! -e /etc/apparmor.d/guardpm-bwrap ]; then
	echo "Next: sudo guardpm setup   (this Ubuntu restricts user namespaces; run it once)"
fi
echo "Then check this machine: guardpm doctor"
