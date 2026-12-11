#!/usr/bin/env bash
# Shorproof installer: checks the toolchain, builds, runs the tests and
# installs the `shorproof` command-line tool into ~/.cargo/bin.
#
#   ./scripts/install.sh                 # everything (build + tests + install)
#   ./scripts/install.sh --no-test       # skip the test suite (faster)
#   ./scripts/install.sh --no-install    # build and test only
#   ./scripts/install.sh --install-rust  # install Rust with rustup if missing
#   ./scripts/install.sh --with-fuzz     # also install nightly + cargo-fuzz
#
# Safe to run several times. Exits non-zero on the first problem.
set -euo pipefail

MSRV="1.85"
RUN_TESTS=1
DO_INSTALL=1
INSTALL_RUST=0
WITH_FUZZ=0
for arg in "$@"; do
  case "$arg" in
    --no-test) RUN_TESTS=0 ;;
    --no-install) DO_INSTALL=0 ;;
    --install-rust) INSTALL_RUST=1 ;;
    --with-fuzz) WITH_FUZZ=1 ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) echo "unknown option: $arg (see --help)" >&2; exit 2 ;;
  esac
done

cd "$(dirname "$0")/.."
step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
die() { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

step "Checking prerequisites"
command -v git >/dev/null || die "git is missing (Debian/Ubuntu: sudo apt install git)"
if ! command -v cc >/dev/null && ! command -v gcc >/dev/null && ! command -v clang >/dev/null; then
  die "a C compiler is missing, needed by libsecp256k1 (Debian/Ubuntu: sudo apt install build-essential; macOS: xcode-select --install)"
fi
if ! command -v cargo >/dev/null; then
  [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
fi
if ! command -v cargo >/dev/null; then
  if [ "$INSTALL_RUST" = 1 ]; then
    step "Installing Rust with rustup (https://rustup.rs)"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    . "$HOME/.cargo/env"
  else
    die "Rust is missing. Install it with: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh  (or rerun with --install-rust)"
  fi
fi
RUSTC_VERSION="$(rustc --version | awk '{print $2}')"
if [ "$(printf '%s\n%s\n' "$MSRV" "$RUSTC_VERSION" | sort -V | head -1)" != "$MSRV" ]; then
  die "Rust $RUSTC_VERSION is too old: shorproof needs $MSRV or newer. Run: rustup update stable"
fi
echo "git: $(git --version | awk '{print $3}'), rustc: $RUSTC_VERSION (minimum $MSRV)"

step "Building (release)"
cargo build --release --locked

if [ "$RUN_TESTS" = 1 ]; then
  step "Running the test suite (a few minutes: hash-based keys are slow to generate)"
  cargo test --release --locked --features parallel
fi

if [ "$DO_INSTALL" = 1 ]; then
  step "Installing the shorproof CLI into ~/.cargo/bin"
  cargo install --path . --locked --force --quiet --features parallel
  BIN="$HOME/.cargo/bin/shorproof"
else
  BIN="./target/release/shorproof"
fi

step "Smoke test"
"$BIN" flags --config forks.example.toml >/dev/null
"$BIN" shrincs-keygen --depth 2 --seed "$(printf '00%.0s' $(seq 48))" 2>/dev/null \
  | grep -q "^public key:" || die "shrincs-keygen did not work"
echo "shorproof CLI works: $BIN"

if [ "$WITH_FUZZ" = 1 ]; then
  step "Installing the fuzzing toolchain (nightly + cargo-fuzz)"
  rustup toolchain install nightly --profile minimal
  cargo install cargo-fuzz --locked
  echo "Run a fuzzer with: (cd fuzz && cargo +nightly fuzz run -O -s none shrincs_mutate)"
fi

step "Done"
cat <<'EOF'
Next steps (see INSTALL.md):
  shorproof --help
  shorproof shrincs-keygen --depth 8 --key-out my.key --state my.state   # EXPERIMENTAL, test networks only
  shorproof flags --config forks.example.toml
Remember: experimental consensus code. Regtest/signet only, never real funds.
EOF
