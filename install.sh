#!/bin/sh
set -e

REPO="aimansam/ciss"
INSTALL_DIR="${CISS_INSTALL_DIR:-/usr/local/bin}"

get_arch() {
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64) echo "x86_64" ;;
        arm64|aarch64) echo "aarch64" ;;
        *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
    esac
}

get_os() {
    os=$(uname -s)
    case "$os" in
        Linux)  echo "linux" ;;
        Darwin) echo "macos" ;;
        *) echo "Unsupported OS: $os" >&2; exit 1 ;;
    esac
}

main() {
    os=$(get_os)
    arch=$(get_arch)
    artifact="ciss-${os}-${arch}"

    if [ -n "$CISS_VERSION" ]; then
        tag="$CISS_VERSION"
    else
        tag=$(curl -sL "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | head -1 | cut -d'"' -f4)
    fi

    if [ -z "$tag" ]; then
        echo "Error: could not determine latest release" >&2
        exit 1
    fi

    url="https://github.com/${REPO}/releases/download/${tag}/${artifact}.tar.gz"

    echo "Installing ciss ${tag} (${os}/${arch})..."

    tmpdir=$(mktemp -d)
    trap "rm -rf '$tmpdir'" EXIT

    curl -sL "$url" -o "${tmpdir}/ciss.tar.gz"
    tar -xzf "${tmpdir}/ciss.tar.gz" -C "${tmpdir}"

    if [ -w "$INSTALL_DIR" ]; then
        mv "${tmpdir}/ciss" "${INSTALL_DIR}/ciss"
    else
        sudo mv "${tmpdir}/ciss" "${INSTALL_DIR}/ciss"
    fi

    chmod +x "${INSTALL_DIR}/ciss"
    echo "Installed ciss to ${INSTALL_DIR}/ciss"
    ciss --version 2>/dev/null || true
}

main
