#!/usr/bin/env sh
# Install the wasmos CLI from submilli/wasmos GitHub Releases.
# Usage:
#   curl -fsSL https://github.com/submilli/wasmos/releases/latest/download/install.sh | sh
#   curl -fsSL https://github.com/submilli/wasmos/releases/latest/download/install.sh | sh -s -- --version v0.2.1 --install-dir "$HOME/.local/bin"

set -eu

REPO="${WASMOS_REPO:-submilli/wasmos}"
VERSION="${WASMOS_VERSION:-latest}"
INSTALL_DIR="${WASMOS_INSTALL_DIR:-${HOME:?HOME must be set}/.local/bin}"
MODIFY_PATH=1
if [ "${WASMOS_NO_MODIFY_PATH:-0}" = "1" ]; then
    MODIFY_PATH=0
fi

fail() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --install-dir|--bin-dir|--prefix)
            [ "$#" -ge 2 ] || fail "$1 requires a value"
            INSTALL_DIR="$2"
            shift 2
            ;;
        --version|--release)
            [ "$#" -ge 2 ] || fail "$1 requires a value"
            VERSION="$2"
            shift 2
            ;;
        --repo)
            [ "$#" -ge 2 ] || fail "$1 requires a value"
            REPO="$2"
            shift 2
            ;;
        --no-modify-path)
            MODIFY_PATH=0
            shift
            ;;
        -h|--help)
            cat <<EOF
Usage: install.sh [OPTIONS]

Options:
  --install-dir DIR  Install directory (default: \$HOME/.local/bin)
  --version TAG      Release tag to install, e.g. v0.2.1 (default: ${VERSION})
  --repo OWNER/R     GitHub repository (default: submilli/wasmos)
  --no-modify-path   Do not edit shell profile to add install directory to PATH
EOF
            exit 0
            ;;
        *)
            fail "Unknown option: $1"
            ;;
    esac
done

[ -n "$INSTALL_DIR" ] || fail "Install directory must not be empty"

detect_target() {
    case "$(uname -s):$(uname -m)" in
        Linux:x86_64|Linux:amd64) echo "linux-x86_64" ;;
        Linux:aarch64|Linux:arm64) echo "linux-arm64" ;;
        Darwin:arm64|Darwin:aarch64) echo "darwin-arm64" ;;
        *) fail "Supported platforms: Linux (x86_64, arm64) and macOS (Apple Silicon). Use install.ps1 on Windows." ;;
    esac
}

command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v tar >/dev/null 2>&1 || fail "tar is required"
if command -v sha256sum >/dev/null 2>&1; then
    HASH_TOOL=sha256sum
elif command -v shasum >/dev/null 2>&1; then
    HASH_TOOL=shasum
else
    fail "sha256sum or shasum is required"
fi

TARGET="$(detect_target)"
RELEASE_URL="https://github.com/${REPO}/releases"

# Resolve `latest` once so SHA256SUMS and the archive always come from the same release.
if [ "$VERSION" = "latest" ]; then
    resolved="$(curl -fsSL --proto '=https' --proto-redir '=https' -o /dev/null -w '%{url_effective}' "${RELEASE_URL}/latest")"
    case "$resolved" in
        "${RELEASE_URL}/tag/"*) VERSION="${resolved##*/}" ;;
        *) fail "Could not resolve the latest release tag" ;;
    esac
fi

case "$VERSION" in
    ''|*[!a-zA-Z0-9._-]*|-*) fail "Invalid release tag: ${VERSION}" ;;
esac

ASSET="wasmos-${TARGET}.tar.gz"
BASE_URL="${RELEASE_URL}/download/${VERSION}"

SCRATCH="$(mktemp -d)"
STAGED=""
cleanup() {
    rm -rf "$SCRATCH"
    if [ -n "$STAGED" ]; then
        rm -f "$STAGED"
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

SUMS="${SCRATCH}/SHA256SUMS"
ARCHIVE="${SCRATCH}/${ASSET}"

echo "Installing wasmos ${VERSION} (${TARGET}) into ${INSTALL_DIR}"
echo "==> Downloading SHA256SUMS"
curl -fsSL --proto '=https' --proto-redir '=https' "${BASE_URL}/SHA256SUMS" -o "$SUMS"

echo "==> Downloading ${ASSET}"
curl -fSL --proto '=https' --proto-redir '=https' --progress-bar "${BASE_URL}/${ASSET}" -o "$ARCHIVE"

expected="$(awk -v name="$ASSET" '$2 == name { print $1 }' "$SUMS")"
[ "${#expected}" -eq 64 ] || fail "Missing or ambiguous checksum for ${ASSET}"
case "$expected" in
    *[!0-9a-fA-F]*) fail "Invalid checksum for ${ASSET}" ;;
esac

if [ "$HASH_TOOL" = "sha256sum" ]; then
    actual="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
else
    actual="$(shasum -a 256 "$ARCHIVE" | awk '{print $1}')"
fi
[ "$actual" = "$(printf '%s' "$expected" | tr A-F a-f)" ] || fail "Checksum mismatch; existing installation was not changed"

STAGE="${SCRATCH}/stage"
mkdir -p "$STAGE"
tar -xzf "$ARCHIVE" -C "$STAGE"
[ -f "$STAGE/wasmos" ] || fail "Archive ${ASSET} did not contain expected 'wasmos' binary"

chmod 755 "$STAGE/wasmos"
INSTALLED_VER="$("$STAGE/wasmos" --version)"

mkdir -p "$INSTALL_DIR"
[ ! -d "${INSTALL_DIR}/wasmos" ] || fail "Installation target ${INSTALL_DIR}/wasmos is a directory"

# Stage on the destination filesystem so replacement is an atomic rename.
STAGED="${INSTALL_DIR}/.wasmos.$$"
cp "$STAGE/wasmos" "$STAGED"
chmod 755 "$STAGED"
mv -f "$STAGED" "${INSTALL_DIR}/wasmos"
STAGED=""

append_path_line() {
    rc_file="$1"
    line="$2"
    mkdir -p "$(dirname "$rc_file")"
    if [ -f "$rc_file" ] && grep -Fq "$INSTALL_DIR" "$rc_file"; then
        return 1
    fi
    {
        printf '\n# wasmos\n'
        printf '%s\n' "$line"
    } >> "$rc_file"
    return 0
}

configure_shell_path() {
    shell_name="$(basename "${SHELL:-}")"
    updated=""
    case "$shell_name" in
        zsh)
            rc="${ZDOTDIR:-$HOME}/.zshrc"
            if append_path_line "$rc" "export PATH=\"${INSTALL_DIR}:\$PATH\""; then
                updated="$rc"
            fi
            ;;
        bash)
            rc="$HOME/.bashrc"
            if append_path_line "$rc" "export PATH=\"${INSTALL_DIR}:\$PATH\""; then
                updated="$rc"
            fi
            if [ "$(uname -s)" = "Darwin" ] || [ -f "$HOME/.bash_profile" ]; then
                if append_path_line "$HOME/.bash_profile" "export PATH=\"${INSTALL_DIR}:\$PATH\""; then
                    updated="${updated:+${updated}, }$HOME/.bash_profile"
                fi
            fi
            ;;
        fish)
            rc="${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish"
            if append_path_line "$rc" "fish_add_path \"${INSTALL_DIR}\""; then
                updated="$rc"
            fi
            ;;
        *)
            rc="$HOME/.profile"
            if append_path_line "$rc" "export PATH=\"${INSTALL_DIR}:\$PATH\""; then
                updated="$rc"
            fi
            ;;
    esac

    if [ -n "$updated" ]; then
        echo ""
        echo "==> Added ${INSTALL_DIR} to PATH in ${updated}"
        if [ "$shell_name" = "fish" ]; then
            echo "Restart your shell or run: source ${rc}"
        else
            echo "Restart your shell or run: export PATH=\"${INSTALL_DIR}:\$PATH\""
        fi
    else
        echo ""
        echo "To use wasmos in this shell now, run: export PATH=\"${INSTALL_DIR}:\$PATH\""
    fi
}

echo ""
echo "Installed ${INSTALLED_VER} to ${INSTALL_DIR}/wasmos"

case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        if [ "$MODIFY_PATH" -eq 1 ]; then
            configure_shell_path
        else
            echo "Add this directory to your PATH: ${INSTALL_DIR}"
        fi
        ;;
esac
