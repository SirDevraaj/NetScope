#!/usr/bin/env bash
set -Eeuo pipefail

# NetScope bootstrap for Debian/Ubuntu/Linux Mint and Arch/Omarchy.
# Run from the repository root: ./setup.sh

ROOT_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
cd "$ROOT_DIR"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; RESET='\033[0m'
log(){ printf "\n${GREEN}[NetScope]${RESET} %s\n" "$*"; }
warn(){ printf "\n${YELLOW}[warning]${RESET} %s\n" "$*" >&2; }
die(){ printf "\n${RED}[error]${RESET} %s\n" "$*" >&2; exit 1; }
have(){ command -v "$1" >/dev/null 2>&1; }
need_sudo(){ if [[ "${EUID}" -eq 0 ]]; then SUDO=; elif have sudo; then SUDO=sudo; else die "Install sudo or run this installer as root."; fi; }

[[ -d backend && -d frontend ]] || die "Run setup.sh from a NetScope repository checkout."
case "$(uname -m)" in x86_64) ;; *) die "Unsupported CPU architecture: $(uname -m). This installer currently targets x86_64 Linux." ;; esac
need_sudo

if [[ -r /etc/os-release ]]; then . /etc/os-release; else die "Cannot identify Linux distribution."; fi
case "${ID:-}" in
  debian|ubuntu|linuxmint|pop|zorin)
    DISTRO_FAMILY=debian
    ;;
  arch|endeavouros|manjaro|omarchy)
    DISTRO_FAMILY=arch
    ;;
  *)
    case " ${ID_LIKE:-} " in
      *" debian "*) DISTRO_FAMILY=debian ;;
      *" arch "*) DISTRO_FAMILY=arch ;;
      *) die "Unsupported distribution: ${PRETTY_NAME:-unknown}. Supported: Debian/Ubuntu/Mint and Arch/Omarchy." ;;
    esac
    ;;
esac
log "Detected ${PRETTY_NAME:-$ID} (${DISTRO_FAMILY})."

install_debian_packages(){
  log "Installing system build dependencies and packaged scanners with APT."
  $SUDO apt-get update
  $SUDO apt-get install -y --no-install-recommends \
    ca-certificates curl git build-essential pkg-config libssl-dev \
    dnsutils whois nmap mtr-tiny ffuf gobuster whatweb nikto \
    python3 python3-venv
}

install_arch_packages(){
  log "Installing system build dependencies and packaged scanners with pacman."
  $SUDO pacman -Sy --needed --noconfirm \
    ca-certificates curl git base-devel pkgconf openssl bind whois python \
    nodejs npm rustup
  for package in nmap mtr ffuf feroxbuster gobuster nuclei whatweb nikto rustscan; do
    if ! pacman -Q "$package" >/dev/null 2>&1; then
      $SUDO pacman -S --needed --noconfirm "$package" || warn "Could not install optional scanner package: $package"
    fi
  done
}

if [[ "$DISTRO_FAMILY" == debian ]]; then
  install_debian_packages
else
  install_arch_packages
fi

# Node 22 satisfies Vite 8's current Node.js engine requirement.
if ! have node || ! node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>22||(a===22&&b>=12)||a>=23?0:1)' ; then
  if [[ "$DISTRO_FAMILY" == debian ]]; then
    log "Installing Node.js 22 from NodeSource (APT's default Node may be too old for Vite 8)."
    curl -fsSL https://deb.nodesource.com/setup_22.x | $SUDO -E bash -
    $SUDO apt-get install -y nodejs
  else
    $SUDO pacman -S --needed --noconfirm nodejs npm
  fi
fi

# Rust toolchain: install rustup for Debian; initialise the distro rustup package on Arch.
if ! have rustup; then
  if [[ "$DISTRO_FAMILY" == debian ]]; then
    log "Installing rustup and the stable Rust toolchain."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    export PATH="$HOME/.cargo/bin:$PATH"
  else
    die "rustup was not installed by pacman; install the rustup package and rerun setup."
  fi
fi
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$HOME/go/bin:$PATH"
log "Ensuring the stable Rust toolchain is available."
rustup toolchain install stable --profile minimal
rustup default stable

# Debian does not package every scanner consistently. Fetch official release
# assets only for missing tools; never replace an installed binary.
install_github_release_asset(){
  local repo="$1" pattern="$2" destination="$3" asset_url
  have python3 || die "python3 is required to resolve release assets."
  asset_url="$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" | python3 -c '
import json,sys
data=json.load(sys.stdin)
needle=sys.argv[1].lower()
assets=data.get("assets",[])
matches=[a for a in assets if needle in a.get("name","").lower() and a.get("name","").lower().endswith((".deb",".tar.gz",".tgz",".zip"))]
if not matches: raise SystemExit("No matching release archive: "+needle)
print(matches[0]["browser_download_url"])
' "$pattern")" || die "Could not find a release asset for $repo ($pattern)."
  local tmp
  tmp="$(mktemp -d)"
  curl -fL --retry 3 "$asset_url" -o "$tmp/asset"
  case "$asset_url" in
    *.deb)
      [[ "$DISTRO_FAMILY" == debian ]] || { rm -rf "$tmp"; die "Unexpected .deb asset for non-Debian system."; }
      $SUDO apt-get install -y "$tmp/asset"
      ;;
    *.tar.gz|*.tgz)
      tar -xzf "$tmp/asset" -C "$tmp"
      local binary
      binary="$(find "$tmp" -type f -perm -u+x | head -n1)"
      [[ -n "$binary" ]] || { rm -rf "$tmp"; die "Release archive contained no executable."; }
      $SUDO install -m 0755 "$binary" "$destination"
      ;;
    *.zip)
      have unzip || { if [[ "$DISTRO_FAMILY" == debian ]]; then $SUDO apt-get install -y unzip; else $SUDO pacman -S --needed --noconfirm unzip; fi; }
      unzip -q "$tmp/asset" -d "$tmp/unpacked"
      local deb binary
      deb="$(find "$tmp/unpacked" -type f -name '*.deb' | head -n1)"
      if [[ -n "$deb" && "$DISTRO_FAMILY" == debian ]]; then
        $SUDO apt-get install -y "$deb"
      else
        binary="$(find "$tmp/unpacked" -type f -name "$(basename "$destination")" | head -n1)"
        [[ -n "$binary" ]] || { rm -rf "$tmp"; die "Release archive did not contain $(basename "$destination")."; }
        $SUDO install -m 0755 "$binary" "$destination"
      fi
      ;;
    *) rm -rf "$tmp"; die "Unsupported release asset format: $asset_url" ;;
  esac
  rm -rf "$tmp"
}

if ! have rustscan; then
  if [[ "$DISTRO_FAMILY" == debian ]]; then
    log "Installing RustScan from its official GitHub release."
    install_github_release_asset "RustScan/RustScan" "rustscan.deb.zip" "/usr/local/bin/rustscan"
  else
    warn "RustScan package was not installed by pacman; install it from your trusted Arch package source if needed."
  fi
fi

if ! have feroxbuster && [[ "$DISTRO_FAMILY" == debian ]]; then
  log "Installing Feroxbuster from its official GitHub release."
  install_github_release_asset "epi052/feroxbuster" "x86_64-linux-feroxbuster.tar.gz" "/usr/local/bin/feroxbuster"
fi

if ! have nuclei && [[ "$DISTRO_FAMILY" == debian ]]; then
  log "Installing Nuclei from its official GitHub release."
  install_github_release_asset "projectdiscovery/nuclei" "linux_amd64.zip" "/usr/local/bin/nuclei"
fi

# Ensure user-local Go-installed binaries are visible to the backend and shells.
mkdir -p "$HOME/.local/bin"
for profile in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.profile"; do
  if [[ -f "$profile" ]] && ! grep -Fq 'HOME/.local/bin' "$profile"; then
    printf '\nexport PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.cargo/bin:$PATH"\n' >> "$profile"
  fi
done

# Fetch the exact Nuclei template tree used by the bounded HTTP checks.
NUCLEI_TEMPLATES_DIR="${NUCLEI_TEMPLATES_DIR:-$HOME/nuclei-templates}"
if [[ ! -d "$NUCLEI_TEMPLATES_DIR/.git" ]]; then
  if [[ -e "$NUCLEI_TEMPLATES_DIR" ]]; then
    warn "Nuclei templates path exists but is not a Git checkout: $NUCLEI_TEMPLATES_DIR; leaving it untouched."
  else
    log "Downloading the official ProjectDiscovery Nuclei templates."
    git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git "$NUCLEI_TEMPLATES_DIR"
  fi
else
  log "Existing Nuclei templates checkout found; leaving it unchanged."
fi

log "Installing Rust backend dependencies (Cargo)."
cargo fetch --manifest-path backend/Cargo.toml
cargo build --release --manifest-path backend/Cargo.toml

log "Installing frontend dependencies and creating the production build."
if [[ -f frontend/package-lock.json ]]; then
  npm --prefix frontend ci
else
  npm --prefix frontend install
fi
npm --prefix frontend run build

mkdir -p data/history
chmod +x launch.sh 2>/dev/null || true

log "Checking scanner availability."
missing=0
for tool in nmap rustscan mtr ffuf feroxbuster gobuster nuclei whatweb nikto dig whois; do
  if have "$tool"; then printf "  [ok]      %s -> %s\n" "$tool" "$(command -v "$tool")"
  else printf "  [missing] %s\n" "$tool"; missing=1
  fi
done
[[ "$missing" -eq 0 ]] || warn "Some optional scanner binaries are missing. NetScope core is built; see the missing list above."

log "Setup complete."
printf '\nStart NetScope with: ./launch.sh\n'
printf 'Then open:            http://127.0.0.1:5173\n'
printf '\nOnly scan systems you own or have explicit permission to assess.\n'
