#!/bin/sh
set -eu

# Fail-closed installer for Tine release binaries.
# Environment overrides:
#   TINE_REPO         GitHub slug "<owner>/<repo>" (default: p-j-r/tine)
#   TINE_VERSION      Release tag such as "v0.3.0" (default: latest GitHub release)
#   TINE_INSTALL_DIR  Destination bin directory (default: ${HOME}/.local/bin)
#   TINE_BASE_URL     Optional base download URL override (requires TINE_VERSION)

TINE_REPO="${TINE_REPO:-p-j-r/tine}"
TINE_VERSION="${TINE_VERSION:-}"
TINE_INSTALL_DIR="${TINE_INSTALL_DIR:-${HOME}/.local/bin}"
TINE_BASE_URL="${TINE_BASE_URL:-}"

tmp_dir=""
stage_bin=""

cleanup_paths() {
  if [ -n "${stage_bin:-}" ]; then
    rm -f "$stage_bin" 2>/dev/null || true
  fi
  if [ -n "${tmp_dir:-}" ]; then
    rm -rf "$tmp_dir" 2>/dev/null || true
  fi
}

cleanup() {
  rc=$?
  sig="${1:-EXIT}"
  trap - EXIT INT TERM
  cleanup_paths
  case "$sig" in
    INT) exit 130 ;;
    TERM) exit 143 ;;
    *) exit "$rc" ;;
  esac
}
trap 'cleanup EXIT' EXIT
trap 'cleanup INT' INT
trap 'cleanup TERM' TERM

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

validate_slug() {
  val="$1"
  label="$2"
  [ -n "$val" ] || die "${label} must not be empty"
  case "$val" in
    *[[:space:]]*|*..*|*\\*|*"?"*|*"#"*|*"&"*)
      die "invalid ${label}: ${val}"
      ;;
  esac
}

detect_target() {
  os_raw="$(uname -s)"
  case "$os_raw" in
    Linux)
      os_triple="unknown-linux-gnu"
      ;;
    Darwin)
      os_triple="apple-darwin"
      ;;
    *)
      die "unsupported OS '${os_raw}' (supported: Linux, Darwin)"
      ;;
  esac

  arch_raw="$(uname -m)"
  case "$arch_raw" in
    x86_64|amd64)
      arch_triple="x86_64"
      ;;
    arm64|aarch64)
      arch_triple="aarch64"
      ;;
    *)
      die "unsupported CPU architecture '${arch_raw}' (supported: x86_64, amd64, arm64, aarch64)"
      ;;
  esac

  printf '%s-%s\n' "$arch_triple" "$os_triple"
}

download_to_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --connect-timeout 15 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- "$url" > "$dest"
  else
    die "neither 'curl' nor 'wget' is installed; cannot download ${url}"
  fi
}

resolve_latest_tag() {
  tag=""
  if command -v curl >/dev/null 2>&1; then
    latest_url="https://github.com/${TINE_REPO}/releases/latest"
    effective_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "$latest_url" 2>/dev/null || true)"
    case "$effective_url" in
      */releases/tag/*)
        tag="${effective_url##*/}"
        ;;
    esac
  fi

  if [ -z "$tag" ]; then
    api_json="${tmp_dir}/latest_release.json"
    api_url="https://api.github.com/repos/${TINE_REPO}/releases/latest"
    download_to_file "$api_url" "$api_json" || die "failed to query latest release for ${TINE_REPO}"
    tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$api_json" | head -n 1)"
  fi

  [ -n "$tag" ] || die "failed to resolve latest release tag for ${TINE_REPO}; set TINE_VERSION explicitly"
  printf '%s\n' "$tag"
}

verify_sha256() {
  sums_file="$1"
  archive_file="$2"
  archive_name="$3"

  if command -v sha256sum >/dev/null 2>&1; then
    hash_tool="sha256sum"
  elif command -v shasum >/dev/null 2>&1; then
    hash_tool="shasum"
  else
    die "SHA-256 verification failed: neither 'sha256sum' nor 'shasum' is installed; refusing unverified install"
  fi

  [ -s "$sums_file" ] || die "SHA-256 verification failed: SHA256SUMS.txt is empty; refusing unverified install"

  expected_hash=""
  match_count=0
  while IFS= read -r line || [ -n "$line" ]; do
    line="$(printf '%s' "$line" | tr -d '\r')"
    [ -n "$line" ] || continue

    cand_hash="${line%%[[:space:]]*}"
    rest="${line#"$cand_hash"}"
    while [ "${rest#[[:space:]]}" != "$rest" ]; do
      rest="${rest#[[:space:]]}"
    done
    rest="${rest#\*}"

    if [ "$rest" = "$archive_name" ] || [ "$rest" = "./$archive_name" ]; then
      match_count=$((match_count + 1))
      expected_hash="$cand_hash"
    fi
  done < "$sums_file"

  if [ "$match_count" -eq 0 ]; then
    die "SHA-256 verification failed: '${archive_name}' not found in SHA256SUMS.txt; refusing unverified install"
  fi
  if [ "$match_count" -ne 1 ]; then
    die "SHA-256 verification failed: multiple entries for '${archive_name}' in SHA256SUMS.txt; refusing unverified install"
  fi

  expected_hash="$(printf '%s' "$expected_hash" | tr 'A-F' 'a-f')"
  if [ "${#expected_hash}" -ne 64 ]; then
    die "SHA-256 verification failed: invalid digest length for '${archive_name}'"
  fi
  case "$expected_hash" in
    *[!0-9a-f]*)
      die "SHA-256 verification failed: non-hex digest '${expected_hash}' for '${archive_name}'"
      ;;
  esac

  if [ "$hash_tool" = "sha256sum" ]; then
    actual_line="$(sha256sum "$archive_file")"
  else
    actual_line="$(shasum -a 256 "$archive_file")"
  fi
  actual_hash="$(printf '%s' "${actual_line%%[[:space:]]*}" | tr 'A-F' 'a-f')"

  if [ -z "$actual_hash" ] || [ "$actual_hash" != "$expected_hash" ]; then
    die "SHA-256 verification failed for '${archive_name}': expected ${expected_hash}, got ${actual_hash}; refusing unverified install"
  fi
}

main() {
  validate_slug "$TINE_REPO" "TINE_REPO"
  case "$TINE_REPO" in
    */*) ;;
    *) die "TINE_REPO must be '<owner>/<repo>', got: ${TINE_REPO}" ;;
  esac
  [ -n "$TINE_INSTALL_DIR" ] || die "TINE_INSTALL_DIR must not be empty"

  target="$(detect_target)"
  tmp_dir="$(mktemp -d)"

  if [ -n "$TINE_VERSION" ]; then
    tag="$TINE_VERSION"
  else
    [ -z "$TINE_BASE_URL" ] || die "TINE_VERSION must be set when TINE_BASE_URL is overridden"
    tag="$(resolve_latest_tag)"
  fi
  validate_slug "$tag" "TINE_VERSION"
  case "$tag" in
    */*) die "invalid TINE_VERSION '${tag}': must not contain '/'" ;;
  esac

  pkg_dir="tine-${tag}-${target}"
  archive_name="${pkg_dir}.tar.gz"

  if [ -n "$TINE_BASE_URL" ]; then
    base_url="${TINE_BASE_URL%/}"
  else
    base_url="https://github.com/${TINE_REPO}/releases/download/${tag}"
  fi

  archive_url="${base_url}/${archive_name}"
  sums_url="${base_url}/SHA256SUMS.txt"

  archive_path="${tmp_dir}/${archive_name}"
  sums_path="${tmp_dir}/SHA256SUMS.txt"

  printf 'Downloading %s ...\n' "$archive_url"
  download_to_file "$archive_url" "$archive_path" || die "failed to download ${archive_url}"
  download_to_file "$sums_url" "$sums_path" || die "failed to download ${sums_url}"

  verify_sha256 "$sums_path" "$archive_path" "$archive_name"

  mkdir -p "${tmp_dir}/extract"
  tar -xzf "$archive_path" -C "${tmp_dir}/extract"

  extracted_bin="${tmp_dir}/extract/${pkg_dir}/tine"
  [ -f "$extracted_bin" ] || die "archive '${archive_name}' did not contain '${pkg_dir}/tine'"

  mkdir -p "$TINE_INSTALL_DIR"
  stage_bin="$(mktemp "${TINE_INSTALL_DIR}/.tine.tmp.XXXXXX")"
  cp "$extracted_bin" "$stage_bin"
  chmod 0755 "$stage_bin"
  mv -f "$stage_bin" "${TINE_INSTALL_DIR}/tine"
  stage_bin=""

  installed_version="$("${TINE_INSTALL_DIR}/tine" --version)"
  printf 'Installed %s to %s/tine\n' "$installed_version" "$TINE_INSTALL_DIR"

  case ":${PATH:-}:" in
    *":${TINE_INSTALL_DIR}:"*) ;;
    *)
      printf 'Note: add %s to your PATH to invoke `tine` directly.\n' "$TINE_INSTALL_DIR"
      ;;
  esac
}

main "$@"
