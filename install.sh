#!/usr/bin/env bash
set -euo pipefail

REPO="g-developer/yct-developer-dist"
VERSION=""
PREFIX="${HOME}/.local"
SKILL_DIR="${HOME}/.agents/skills/yct-developer"
PROJECT_ROOT=""
LINK_HOSTS=1

usage() {
  cat <<'EOF'
Install yct-developer CLI binary, skill bundle, and compiled snapshot.

Options:
  --version <tag>     Release tag to install (default: latest, e.g. v2.0.1)
  --prefix <dir>      Install prefix for bin/yct-developer (default: ~/.local)
  --skill-dir <dir>   Target skill directory (default: ~/.agents/skills/yct-developer)
  --root <repo>       Optional project repo path to run `yct-developer doctor` against
  --no-links          Do not create ~/.claude/skills or ~/.codex/skills symlinks
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="${2:-}"; shift 2 ;;
    --prefix) PREFIX="${2:-}"; shift 2 ;;
    --skill-dir) SKILL_DIR="${2:-}"; shift 2 ;;
    --root) PROJECT_ROOT="${2:-}"; shift 2 ;;
    --no-links) LINK_HOSTS=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

detect_platform() {
  local os arch
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"
  case "$os" in
    darwin|linux) ;;
    *) echo "Unsupported OS: $os" >&2; exit 1 ;;
  esac
  case "$arch" in
    arm64|aarch64) arch="arm64" ;;
    x86_64|amd64) arch="amd64" ;;
    *) echo "Unsupported arch: $arch" >&2; exit 1 ;;
  esac
  printf '%s %s\n' "$os" "$arch"
}

resolve_latest_tag() {
  local loc tag
  loc="$(curl -fsSI -o /dev/null -w '%{redirect_url}' "https://github.com/${REPO}/releases/latest")"
  tag="${loc##*/}"
  if [[ -z "$tag" || "$tag" == "latest" ]]; then
    tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
      | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  fi
  if [[ -z "$tag" ]]; then
    echo "Failed to resolve latest release tag for ${REPO}" >&2
    exit 1
  fi
  printf '%s\n' "$tag"
}

verify_sha256() {
  local sums_file="$1" target_file="$2" base expected actual
  base="$(basename "$target_file")"
  expected="$(awk -v f="$base" '$2 == f || $2 == ("*" f) { print $1; exit }' "$sums_file")"
  if [[ -z "$expected" ]]; then
    echo "Missing checksum entry for ${base}" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$target_file" | awk '{print $1}')"
  else
    actual="$(shasum -a 256 "$target_file" | awk '{print $1}')"
  fi
  if [[ "$expected" != "$actual" ]]; then
    echo "SHA-256 mismatch for ${base}: expected ${expected}, got ${actual}" >&2
    exit 1
  fi
}

read -r OS ARCH < <(detect_platform)
if [[ -z "$VERSION" ]]; then
  VERSION="$(resolve_latest_tag)"
fi

BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
BIN_TAR="yct-developer-${OS}-${ARCH}.tar.gz"
SKILL_TAR="yct-developer-skill-${VERSION}.tar.gz"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading yct-developer ${VERSION} (${OS}/${ARCH})..."
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMPDIR}/SHA256SUMS.txt"
curl -fsSL "${BASE_URL}/${BIN_TAR}" -o "${TMPDIR}/${BIN_TAR}"
curl -fsSL "${BASE_URL}/${SKILL_TAR}" -o "${TMPDIR}/${SKILL_TAR}"

verify_sha256 "${TMPDIR}/SHA256SUMS.txt" "${TMPDIR}/${BIN_TAR}"
verify_sha256 "${TMPDIR}/SHA256SUMS.txt" "${TMPDIR}/${SKILL_TAR}"

mkdir -p "${PREFIX}/bin" "${HOME}/.local/catalog" "$(dirname "$SKILL_DIR")"
tar -xzf "${TMPDIR}/${BIN_TAR}" -C "${TMPDIR}"
chmod 0755 "${TMPDIR}/yct-developer"
mv -f "${TMPDIR}/yct-developer" "${PREFIX}/bin/yct-developer"

STAGE_SKILL="${TMPDIR}/skill-extract"
mkdir -p "$STAGE_SKILL"
tar -xzf "${TMPDIR}/${SKILL_TAR}" -C "$STAGE_SKILL"
rm -rf "${SKILL_DIR}.new"
cp -R "${STAGE_SKILL}/yct-developer" "${SKILL_DIR}.new"
rm -rf "$SKILL_DIR"
mv "${SKILL_DIR}.new" "$SKILL_DIR"

SNAPSHOT_SRC="${SKILL_DIR}/catalog/cards-v2.snapshot.json"
if [[ -f "$SNAPSHOT_SRC" ]]; then
  cp -f "$SNAPSHOT_SRC" "${HOME}/.local/catalog/cards-v2.snapshot.json.tmp"
  mv -f "${HOME}/.local/catalog/cards-v2.snapshot.json.tmp" "${HOME}/.local/catalog/cards-v2.snapshot.json"
fi

if [[ "$LINK_HOSTS" -eq 1 ]]; then
  for host_dir in "${HOME}/.claude" "${HOME}/.codex"; do
    if [[ -d "$host_dir" ]]; then
      mkdir -p "${host_dir}/skills"
      ln -sfn "$SKILL_DIR" "${host_dir}/skills/yct-developer"
    fi
  done
fi

"${PREFIX}/bin/yct-developer" version
if [[ ! -f "${HOME}/.yct-dev/policy.yaml" ]]; then
  "${PREFIX}/bin/yct-developer" init --global >/dev/null
fi

if [[ -n "$PROJECT_ROOT" ]]; then
  "${PREFIX}/bin/yct-developer" doctor --root "$PROJECT_ROOT" --snapshot-source "$SNAPSHOT_SRC" --json
fi

echo "Installed yct-developer -> ${PREFIX}/bin/yct-developer"
echo "Installed skill bundle -> ${SKILL_DIR}"
