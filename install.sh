#!/usr/bin/env sh
set -eu

# agy-persistent one-line installer for Linux and macOS (no Go required).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/amidrent/agy-persistent/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/amidrent/agy-persistent/main/install.sh | AGY_PERSISTENT_VERSION=v0.3.0 sh
#   ./install.sh [--from-source] [--version v0.3.0] [--bin-dir ~/.local/bin]

REPO="amidrent/agy-persistent"
VERSION="${AGY_PERSISTENT_VERSION:-${AGY_PERSIST_VERSION:-}}"
BIN_DIR="${AGY_PERSISTENT_BIN_DIR:-${AGY_PERSIST_BIN_DIR:-$HOME/.local/bin}}"
FROM_SOURCE=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --from-source)
      FROM_SOURCE=1
      shift
      ;;
    --version)
      if [ "$#" -lt 2 ]; then
        echo "error: --version requires a value (e.g. v0.3.0)" >&2
        exit 1
      fi
      VERSION="$2"
      shift 2
      ;;
    --bin-dir)
      if [ "$#" -lt 2 ]; then
        echo "error: --bin-dir requires a directory path" >&2
        exit 1
      fi
      BIN_DIR="$2"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Install agy-persistent binary and native Antigravity plugin (Linux & macOS).

Options:
  --version <tag>   Install a specific release tag (default: latest release)
  --bin-dir <dir>   Binary install directory (default: $HOME/.local/bin)
  --from-source     Build locally from Go source instead of downloading release binaries

Environment variables:
  AGY_PERSISTENT_VERSION   Release tag override (e.g. v0.3.0)
  AGY_PERSISTENT_BIN_DIR   Binary install directory override
  AGY_PERSIST_VERSION and AGY_PERSIST_BIN_DIR are legacy fallbacks.
EOF
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 1
      ;;
  esac
done

detect_os() {
  raw_os="$(uname -s 2>/dev/null || echo unknown)"
  case "$raw_os" in
    Linux)  echo "linux" ;;
    Darwin) echo "darwin" ;;
    *)
      echo "error: unsupported OS '$raw_os' (supported: Linux, macOS; use install.ps1 on Windows)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  raw_arch="$(uname -m 2>/dev/null || echo unknown)"
  case "$raw_arch" in
    x86_64|amd64)  echo "amd64" ;;
    arm64|aarch64) echo "arm64" ;;
    *)
      echo "error: unsupported architecture '$raw_arch' (supported: amd64, arm64)" >&2
      exit 1
      ;;
  esac
}

download_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 2 --connect-timeout 15 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 15 -O "$dest" "$url"
  else
    echo "error: neither curl nor wget is available for downloading $url" >&2
    return 1
  fi
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    echo "error: neither sha256sum nor shasum is installed; cannot verify checksums" >&2
    return 1
  fi
}

verify_checksum() {
  checksums_file="$1"
  artifact_name="$2"
  artifact_path="$3"

  expected="$(awk -v name="$artifact_name" '$2 == name || $2 == ("*" name) {print $1; exit}' "$checksums_file")"
  if [ -z "$expected" ]; then
    echo "error: checksum entry for '$artifact_name' not found in checksums.txt" >&2
    return 1
  fi
  actual="$(sha256_file "$artifact_path")"
  if [ "$actual" != "$expected" ]; then
    echo "error: SHA-256 mismatch for '$artifact_name'!" >&2
    echo "  expected: $expected" >&2
    echo "  actual:   $actual" >&2
    return 1
  fi
  echo "[agy-persistent] verified SHA-256 for $artifact_name"
}

install_binary() (
  mkdir -p "$BIN_DIR"
  if [ -d "${BIN_DIR}/agy-persistent" ] || [ -d "${BIN_DIR}/agy-persist" ]; then
    echo "error: binary or compatibility alias points to a directory in ${BIN_DIR}" >&2
    exit 1
  fi
  # Stage both entries on the destination filesystem for atomic replacement.
  stage="$(mktemp -d "${BIN_DIR}/.agy-persistent.XXXXXXXX")"
  trap 'rm -rf "$stage"' EXIT
  cp "$1" "${stage}/agy-persistent"
  chmod 0755 "${stage}/agy-persistent"
  ln -s agy-persistent "${stage}/agy-persist"
  mv -f "${stage}/agy-persistent" "${BIN_DIR}/agy-persistent"
  mv -f "${stage}/agy-persist" "${BIN_DIR}/agy-persist"
  echo "[agy-persistent] installed binary to ${BIN_DIR}/agy-persistent"
)

install_plugin_dir() {
  plugin_dir="$1"
  if [ ! -f "${plugin_dir}/plugin.json" ]; then
    echo "error: plugin.json not found in ${plugin_dir}" >&2
    exit 1
  fi

  # Retire old hooks and MCP registration before either installation path.
  plugins_dir="${HOME:?HOME is required}/.gemini/config/plugins"
  legacy_dir="${plugins_dir}/agy-persist"
  if [ -d "$legacy_dir" ] || [ -L "$legacy_dir" ]; then
    echo "[agy-persistent] removing legacy plugin ${legacy_dir}"
    rm -rf "$legacy_dir"
  fi

  if command -v agy >/dev/null 2>&1; then
    echo "[agy-persistent] installing Antigravity plugin via 'agy plugin install'..."
    if agy plugin install "$plugin_dir"; then
      echo "[agy-persistent] plugin installed via agy CLI"
      return 0
    fi
    echo "[agy-persistent] warning: 'agy plugin install' returned non-zero; falling back to direct copy" >&2
  fi

  fallback_dir="${plugins_dir}/agy-persistent"
  mkdir -p "$plugins_dir"
  rm -rf "$fallback_dir"
  cp -R "$plugin_dir" "$fallback_dir"
  echo "[agy-persistent] copied plugin bundle to ${fallback_dir}"
  echo "[agy-persistent] note: once 'agy' is on PATH, you can verify with: agy plugin validate \"${fallback_dir}\" --strict --json"
}

build_from_source() {
  tmp_dir="$1"
  if ! command -v go >/dev/null 2>&1; then
    echo "error: Go is required for --from-source build (install Go 1.26+ or use a published GitHub Release)" >&2
    exit 1
  fi

  src_dir=""
  if [ -z "$VERSION" ] && [ -f "./go.mod" ] && [ -f "./cmd/agy-persistent/main.go" ] && [ -f "./plugin/plugin.json" ]; then
    src_dir="$(pwd)"
    echo "[agy-persistent] building from local checkout: ${src_dir}"
  else
    if ! command -v git >/dev/null 2>&1; then
      echo "error: git is required to clone ${REPO} for --from-source build" >&2
      exit 1
    fi
    src_dir="${tmp_dir}/src"
    echo "[agy-persistent] cloning https://github.com/${REPO}.git..."
    if [ -n "$VERSION" ]; then
      git clone --depth 1 --branch "$VERSION" "https://github.com/${REPO}.git" "$src_dir"
    else
      git clone --depth 1 "https://github.com/${REPO}.git" "$src_dir"
    fi
  fi

  built_bin="${tmp_dir}/agy-persistent"
  (
    cd "$src_dir"
    CGO_ENABLED=0 go build -trimpath -o "$built_bin" ./cmd/agy-persistent
  )
  install_binary "$built_bin"
  install_plugin_dir "${src_dir}/plugin"
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
BIN_ASSET="agy-persistent-${OS}-${ARCH}"
PLUGIN_ASSET="agy-persistent-plugin.tar.gz"
CHECKSUMS_ASSET="checksums.txt"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
trap 'rm -rf "$TMP_DIR"; exit 130' INT
trap 'rm -rf "$TMP_DIR"; exit 143' TERM

if [ "$FROM_SOURCE" -eq 1 ]; then
  build_from_source "$TMP_DIR"
else
  if [ -n "$VERSION" ]; then
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  else
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  fi

  echo "[agy-persistent] downloading ${BIN_ASSET} and ${PLUGIN_ASSET} from ${BASE_URL}..."
  if download_file "${BASE_URL}/${CHECKSUMS_ASSET}" "${TMP_DIR}/${CHECKSUMS_ASSET}" \
    && download_file "${BASE_URL}/${BIN_ASSET}" "${TMP_DIR}/${BIN_ASSET}" \
    && download_file "${BASE_URL}/${PLUGIN_ASSET}" "${TMP_DIR}/${PLUGIN_ASSET}"; then
    verify_checksum "${TMP_DIR}/${CHECKSUMS_ASSET}" "$BIN_ASSET" "${TMP_DIR}/${BIN_ASSET}"
    verify_checksum "${TMP_DIR}/${CHECKSUMS_ASSET}" "$PLUGIN_ASSET" "${TMP_DIR}/${PLUGIN_ASSET}"

    install_binary "${TMP_DIR}/${BIN_ASSET}"

    PLUGIN_EXTRACT="${TMP_DIR}/plugin-extract"
    mkdir -p "$PLUGIN_EXTRACT"
    tar -xzf "${TMP_DIR}/${PLUGIN_ASSET}" -C "$PLUGIN_EXTRACT"
    if [ -f "${PLUGIN_EXTRACT}/plugin/plugin.json" ]; then
      install_plugin_dir "${PLUGIN_EXTRACT}/plugin"
    elif [ -f "${PLUGIN_EXTRACT}/plugin.json" ]; then
      install_plugin_dir "$PLUGIN_EXTRACT"
    else
      echo "error: extracted ${PLUGIN_ASSET} does not contain plugin.json" >&2
      exit 1
    fi
  else
    echo "error: failed to download release artifacts from ${BASE_URL}" >&2
    echo "hint: verify network connectivity and release tag, or re-run with --from-source explicitly to build locally with Go" >&2
    exit 1
  fi
fi

echo ""
"${BIN_DIR}/agy-persistent" version

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    echo ""
    echo "[agy-persistent] PATH hint: ${BIN_DIR} is not currently on your PATH."
    echo "Add it to your shell profile (~/.bashrc, ~/.zshrc, or ~/.profile):"
    echo "  export PATH=\"${BIN_DIR}:\$PATH\""
    ;;
esac

echo "[agy-persistent] installation complete! Restart Antigravity or start a new session to use the native MCP tools."
