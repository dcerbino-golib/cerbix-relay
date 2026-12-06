#!/bin/sh
# Builds the Linux ARM64 distribution of cerbix-relay (M4.3) from a clean Git
# checkout, on macOS or Linux, with only the Go toolchain, git, tar and a
# SHA-256 tool. Usage, from the repository root:
#
#   deploy/build-dist.sh [VERSION]
#
# VERSION defaults to "git describe --tags --always --dirty". Output, ignored by
# Git:
#   dist/cerbix-relay-VERSION-linux-arm64/          the distribution directory
#   dist/cerbix-relay-VERSION-linux-arm64.tar.gz    the same, archived
#   dist/cerbix-relay-VERSION-linux-arm64.tar.gz.sha256
#
# The executable is static (CGO_ENABLED=0), built with -trimpath and the
# version injected with -X main.version; Go records the VCS revision itself.
# The same source and Go version produce the same executable bytes.
# A dirty tree is refused unless CERBIX_ALLOW_DIRTY=1 (development only).
# It creates no tag or release and does not touch anything outside dist/.
set -eu

die() {
	echo "build-dist: $*" >&2
	exit 1
}

[ -f go.mod ] && [ -f cmd/cerbix-relay/main.go ] || die "run from the repository root"
command -v go >/dev/null || die "go not found"
command -v git >/dev/null || die "git not found"
if command -v sha256sum >/dev/null; then
	sha() { sha256sum "$@"; }
elif command -v shasum >/dev/null; then
	sha() { shasum -a 256 "$@"; }
else
	die "no sha256sum or shasum"
fi

if [ -n "$(git status --porcelain)" ] && [ "${CERBIX_ALLOW_DIRTY:-0}" != 1 ]; then
	die "working tree is not clean (commit first, or CERBIX_ALLOW_DIRTY=1 for a development build)"
fi
VERSION=${1:-$(git describe --tags --always --dirty)}
printf '%s\n' "$VERSION" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$' || die "invalid version: $VERSION"
REVISION=$(git rev-parse HEAD)

NAME=cerbix-relay-$VERSION-linux-arm64
OUT=dist/$NAME
[ ! -e "$OUT" ] && [ ! -e "$OUT.tar.gz" ] || die "$OUT already exists; remove it or choose another version"
mkdir -p "$OUT/bin" "$OUT/deploy/libexec" "$OUT/deploy/systemd" "$OUT/deploy/networkmanager" "$OUT/deploy/nftables" "$OUT/configs" "$OUT/docs"

CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=true \
	-ldflags "-X main.version=$VERSION" -o "$OUT/bin/cerbix-relay" ./cmd/cerbix-relay

# Distribution file list (see docs/deployment.md, "Distribution contents").
cp deploy/cerbix-relay-deploy "$OUT/deploy/"
cp deploy/libexec/cerbix-relay-ready deploy/libexec/cerbix-relay-nm "$OUT/deploy/libexec/"
cp deploy/systemd/cerbix-relay.service deploy/systemd/cerbix-relay-guard.service \
	deploy/systemd/cerbix-relay-interfaces.service deploy/systemd/cerbix-relay.sysusers "$OUT/deploy/systemd/"
cp deploy/networkmanager/cerbix-client.nmconnection deploy/networkmanager/cerbix-device.nmconnection \
	deploy/networkmanager/interfaces.env "$OUT/deploy/networkmanager/"
cp deploy/nftables/cerbix-relay.nft "$OUT/deploy/nftables/"
cp configs/example.json "$OUT/configs/"
cp docs/deployment.md docs/configuration.md docs/private-configuration.md docs/migration-from-poc.md "$OUT/docs/"
cp LICENSE README.md "$OUT/"
chmod 0755 "$OUT/bin/cerbix-relay" "$OUT/deploy/cerbix-relay-deploy" "$OUT/deploy/libexec/"*

{
	echo "version: $VERSION"
	echo "revision: $REVISION"
	echo "platform: linux/arm64"
	echo "cgo: disabled"
	echo "toolchain: $(go env GOVERSION)"
	echo "flags: -trimpath -buildvcs=true -ldflags \"-X main.version=$VERSION\""
} >"$OUT/BUILDINFO"

(cd "$OUT" && find . -type f | LC_ALL=C sort | sed 's|^\./||' | while IFS= read -r f; do sha "$f"; done) >"dist/.$NAME.sums"
mv "dist/.$NAME.sums" "$OUT/SHA256SUMS"

# Archive without macOS metadata; owner and group are root in the archive.
(cd dist && COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata --uid 0 --gid 0 --uname root --gname root -czf "$NAME.tar.gz" "$NAME") 2>/dev/null ||
	(cd dist && COPYFILE_DISABLE=1 tar --owner=0 --group=0 -czf "$NAME.tar.gz" "$NAME")
(cd dist && sha "$NAME.tar.gz" >"$NAME.tar.gz.sha256")

echo "built $OUT"
cat "$OUT/BUILDINFO"
cat "dist/$NAME.tar.gz.sha256"
