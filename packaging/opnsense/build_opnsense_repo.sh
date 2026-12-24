#!/bin/sh
#
# Build the signed OPNsense (FreeBSD pkg) repository for os-nebula-commander. Runs on
# FreeBSD (pkg repo needs it); the publish workflow runs it in a FreeBSD VM.
#
#   build_opnsense_repo.sh <packages dir> <output dir> <private key> <public key>
#
# <packages dir>  the os-nebula-commander-*.pkg files to serve (checksums already verified)
# <output dir>    replaced: becomes the repository root (meta.conf, data.pkg,
#                 packagesite.pkg, All/*.pkg), served at
#                 https://pkgs.nebulacommander.com/opnsense/${ABI}/
# <private key>   the RSA repository signing key (PEM)
# <public key>    its public half, as firewalls install it; the result is checked against it
#                 the way a firewall would (pkg update with only this repository)

set -eu

[ $# -eq 4 ] || { echo "usage: $0 <packages dir> <output dir> <private key> <public key>" >&2; exit 2; }
IN=$1 OUT=$2 KEY=$3 PUB=$4

die() { echo "build_opnsense_repo: $*" >&2; exit 1; }

[ "$(uname -s)" = FreeBSD ] || die "run this on FreeBSD (pkg repo needs it)"
ls "$IN"/os-nebula-commander-*.pkg >/dev/null 2>&1 || die "no os-nebula-commander-*.pkg in $IN"

rm -rf "$OUT"
mkdir -p "$OUT/All"
cp "$IN"/os-nebula-commander-*.pkg "$OUT/All/"
pkg repo "$OUT" "rsa:$KEY" >/dev/null || die "pkg repo failed"

# Check as a firewall would: a pkg with only this repository, trusting only the public key.
T=$(mktemp -d /tmp/nc-opnsense-repo.XXXXXX)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/repos" "$T/db"
cat > "$T/repos/NebulaCommander.conf" <<CONF
NebulaCommander: {
  url: "file://$(cd "$OUT" && pwd)",
  signature_type: "pubkey",
  pubkey: "$PUB",
  enabled: yes
}
CONF
P="pkg -o PKG_DBDIR=$T/db -o REPOS_DIR=$T/repos"
$P update -f -r NebulaCommander >/dev/null || die "the repository does not verify with $PUB"
$P rquery -r NebulaCommander '%n-%v' | grep '^os-nebula-commander-' || die "os-nebula-commander is not in the catalogue (or its signature did not verify)"
