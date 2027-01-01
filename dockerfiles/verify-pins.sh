#!/usr/bin/env bash
# Verify the signatures of the tools put in the images, and print the values to pin.
# Needs docker (with buildx), cosign, curl, openssl and python3. Writes only to a temporary
# directory. Usage: dockerfiles/verify-pins.sh
set -euo pipefail

# Versions default to the ones of the Dockerfile.
dockerfile="$(dirname "$(readlink -f "$0")")/Dockerfile"
pinned() {
    sed -n "s/^ARG $1=//p" "$dockerfile" | head -n 1
}
SYFT_VERSION="${SYFT_VERSION:-$(pinned SYFT_VERSION)}"
GRYPE_VERSION="${GRYPE_VERSION:-$(pinned GRYPE_VERSION)}"
# Latest release of this line, not the newest Opengrep of all.
OPENGREP_LINE="${OPENGREP_LINE:-v2.2.}"
IMAGES=(
    "python:3.13-slim-trixie"
    "ghcr.io/astral-sh/uv:0.14"
    "ghcr.io/sigstore/cosign/cosign:v3.1.7"
)
ISSUER="https://token.actions.githubusercontent.com"

for tool in docker cosign curl openssl python3; do
    command -v "$tool" >/dev/null || { echo "Missing: $tool" >&2; exit 1; }
done
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

# Download a release asset of a GitHub repository.
asset() {
    curl --proto '=https' --tlsv1.2 -fsSL -o "$3" \
        "https://github.com/$1/releases/download/$2/$3"
}

# Print the identity written in a certificate.
identity() {
    openssl x509 "$@" -noout -ext subjectAltName | sed -n 's/^ *URI://p'
}

echo "== Image digests"
declare -A digests
for image in "${IMAGES[@]}"; do
    digests[$image]="$(docker buildx imagetools inspect "$image" --format '{{.Manifest.Digest}}')"
    echo "$image@${digests[$image]}"
done

echo "== cosign image: signature and entry point"
cosign_image="ghcr.io/sigstore/cosign/cosign@${digests[ghcr.io/sigstore/cosign/cosign:v3.1.7]}"
cosign verify "$cosign_image" \
    --certificate-identity keyless@projectsigstore.iam.gserviceaccount.com \
    --certificate-oidc-issuer https://accounts.google.com >/dev/null
docker pull --quiet "$cosign_image" >/dev/null
docker image inspect --format 'entrypoint: {{json .Config.Entrypoint}}' "$cosign_image"

for tool in syft grype; do
    if [[ $tool == syft ]]; then version="$SYFT_VERSION"; else version="$GRYPE_VERSION"; fi
    echo "== $tool $version"
    sums="${tool}_${version}_checksums.txt"
    asset "anchore/$tool" "v$version" "$sums"
    asset "anchore/$tool" "v$version" "$sums.sigstore.json"
    cosign verify-blob "$sums" --bundle "$sums.sigstore.json" \
        --certificate-identity-regexp "^https://github\.com/anchore/$tool/\.github/workflows/.+" \
        --certificate-oidc-issuer "$ISSUER"
    python3 -I -c 'import base64, json, sys
material = json.load(open(sys.argv[1]))["verificationMaterial"]
entry = material.get("certificate") or material["x509CertificateChain"]["certificates"][0]
sys.stdout.buffer.write(base64.b64decode(entry["rawBytes"]))' "$sums.sigstore.json" >"$tool.der"
    echo "identity: $(identity -inform der -in "$tool.der")"
done

opengrep="$(curl --proto '=https' --tlsv1.2 -fsSL \
    'https://api.github.com/repos/opengrep/opengrep/releases?per_page=30' |
    python3 -I -c 'import json, sys
line = sys.argv[1]
print(next(r["tag_name"] for r in json.load(sys.stdin)
           if r["tag_name"].startswith(line) and not r["prerelease"]))' "$OPENGREP_LINE")"
echo "== opengrep $opengrep"
for binary in opengrep_linux_x86 opengrep_linux_aarch64; do
    for file in "$binary" "$binary.cert" "$binary.sig"; do
        asset opengrep/opengrep "$opengrep" "$file"
    done
    cosign verify-blob "$binary" --certificate "$binary.cert" --signature "$binary.sig" \
        --certificate-identity-regexp '^https://github\.com/opengrep/opengrep/\.github/workflows/rolling-release\.yml@refs/heads/.+' \
        --certificate-oidc-issuer "$ISSUER"
    if grep -q 'BEGIN CERTIFICATE' "$binary.cert"; then
        cp "$binary.cert" "$binary.pem"
    else
        base64 -d "$binary.cert" >"$binary.pem"
    fi
    echo "identity ($binary): $(identity -in "$binary.pem")"
done
echo "== Done"
