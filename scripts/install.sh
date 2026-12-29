#!/usr/bin/env bash
set -euo pipefail

REPO="V0val0x/AgentWire"
INSTALL_DIR="${AGENTWIRE_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${AGENTWIRE_VERSION:-latest}"

detect_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"

  case "${os}/${arch}" in
    Darwin/arm64|Darwin/aarch64)
      echo "aarch64-apple-darwin"
      ;;
    Darwin/x86_64)
      echo "x86_64-apple-darwin"
      ;;
    Linux/x86_64|Linux/amd64)
      echo "x86_64-unknown-linux-gnu"
      ;;
    *)
      echo "Unsupported platform: ${os}/${arch}. Build from source with cargo build --release --bin agentwire." >&2
      exit 1
      ;;
  esac
}

verify_sha256() {
  local archive="$1"
  local checksums="$2"
  local expected actual

  expected="$(grep " ${archive}$" "${checksums}" | awk '{print $1}' | head -n 1 || true)"
  if [[ -z "${expected}" ]]; then
    expected="$(grep "${archive}" "${checksums}" | awk '{print $1}' | head -n 1 || true)"
  fi
  if [[ -z "${expected}" ]]; then
    echo "Could not find checksum for ${archive} in SHA256SUMS.txt" >&2
    exit 1
  fi

  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "${archive}" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "${archive}" | awk '{print $1}')"
  else
    echo "Neither sha256sum nor shasum found; refusing unverified install." >&2
    exit 1
  fi

  if [[ "${actual}" != "${expected}" ]]; then
    echo "SHA-256 verification failed for ${archive}!" >&2
    echo "  expected: ${expected}" >&2
    echo "  actual:   ${actual}" >&2
    exit 1
  fi
}

main() {
  local target archive base_url tmp_dir
  target="$(detect_target)"
  archive="agentwire-${target}.tar.gz"

  if [[ "${VERSION}" == "latest" ]]; then
    base_url="https://github.com/${REPO}/releases/latest/download"
  else
    base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  fi

  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' EXIT

  echo "Downloading ${archive} (${VERSION})..."
  curl -fsSL "${base_url}/${archive}" -o "${tmp_dir}/${archive}"
  curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmp_dir}/SHA256SUMS.txt"

  (cd "${tmp_dir}" && verify_sha256 "${archive}" "SHA256SUMS.txt")
  echo "SHA-256 verified."

  mkdir -p "${INSTALL_DIR}"
  tar -xzf "${tmp_dir}/${archive}" -C "${tmp_dir}"
  install -m 0755 "${tmp_dir}/agentwire" "${INSTALL_DIR}/agentwire"

  echo "Installed agentwire to ${INSTALL_DIR}/agentwire"
  if [[ ":${PATH}:" != *":${INSTALL_DIR}:"* ]]; then
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
  fi
  echo "Run 'agentwire doctor' to verify your setup."
}

main "$@"
