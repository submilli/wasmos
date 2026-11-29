#!/usr/bin/env sh
# Install the wasmos CLI from submilli/wasmos GitHub Releases.
# Usage:
#   curl -fsSL https://github.com/submilli/wasmos/releases/latest/download/install.sh | sh
#   curl -fsSL https://github.com/submilli/wasmos/releases/latest/download/install.sh | sh -s -- --bin-dir "$HOME/.local/bin"

set -eu

REPO="${WASMOS_REPO:-submilli/wasmos}"
VERSION="${WASMOS_VERSION:-latest}"
BIN_DIR="${WASMOS_INSTALL_DIR:-$HOME/.wasmos/bin}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --bin-dir|--prefix)
            BIN_DIR="$2"
            shift 2
            ;;
        --version|--release)
            VERSION="$2"
            shift 2
            ;;
        --repo)
            REPO="$2"
            shift 2
            ;;
        -h|--help)
            cat <<EOF
Usage: install.sh [OPTIONS]

Options:
  --bin-dir DIR   Install directory (default: \$HOME/.wasmos/bin)
  --version TAG   Release tag to install, e.g. v0.2.1 (default: ${VERSION})
  --repo OWNER/R  GitHub repository (default: submilli/wasmos)
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

detect_target() {
    os="$(uname -s | tr '[:upper:]' '[:lower:]')"
    arch="$(uname -m)"
    case "$os" in
        linux) os="linux" ;;
        darwin) os="darwin" ;;
        *)
            echo "Unsupported OS: $os (use install.ps1 on Windows)" >&2
            exit 1
            ;;
    esac
    case "$arch" in
        x86_64|amd64) arch="x86_64" ;;
        aarch64|arm64) arch="arm64" ;;
        *)
            echo "Unsupported architecture: $arch" >&2
            exit 1
            ;;
    esac
    target="${os}-${arch}"
    case "$target" in
        linux-x86_64|linux-arm64|darwin-arm64) echo "$target" ;;
        *)
            echo "No prebuilt wasmos binary available for target: $target" >&2
            exit 1
            ;;
    esac
}

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Error: required tool '$1' not found on PATH." >&2
        exit 1
    fi
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "Error: neither sha256sum nor shasum found on PATH." >&2
        exit 1
    fi
}

require_cmd curl
require_cmd tar

TARGET="$(detect_target)"
ASSET="wasmos-${TARGET}.tar.gz"

if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT INT TERM

SUMS="${TMPDIR_WORK}/SHA256SUMS"
ARCHIVE="${TMPDIR_WORK}/${ASSET}"

echo "Installing wasmos (${VERSION}) for ${TARGET} into ${BIN_DIR}"
echo "==> Downloading SHA256SUMS"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "$SUMS"

echo "==> Downloading ${ASSET}"
curl -fSL --progress-bar "${BASE_URL}/${ASSET}" -o "$ARCHIVE"

expected="$(awk -v name="$ASSET" '$2 == name { print $1 }' "$SUMS")"
if [ -z "$expected" ]; then
    echo "Error: ${ASSET} not listed in SHA256SUMS" >&2
    exit 1
fi
actual="$(sha256_file "$ARCHIVE")"
if [ "$actual" != "$expected" ]; then
    echo "Error: SHA-256 mismatch for ${ASSET} (expected ${expected}, got ${actual})" >&2
    exit 1
fi

STAGE="${TMPDIR_WORK}/stage"
mkdir -p "$STAGE"
tar -xzf "$ARCHIVE" -C "$STAGE"

if [ ! -f "$STAGE/wasmos" ]; then
    echo "Error: archive ${ASSET} did not contain expected 'wasmos' binary" >&2
    exit 1
fi

mkdir -p "$BIN_DIR"
chmod 755 "$STAGE/wasmos"
mv -f "$STAGE/wasmos" "${BIN_DIR}/wasmos"

echo ""
echo "Installed $("${BIN_DIR}/wasmos" --version) to ${BIN_DIR}/wasmos"

case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *)
        cat <<EOF

Add ${BIN_DIR} to your PATH:
  export PATH="${BIN_DIR}:\$PATH"
EOF
        ;;
esac
