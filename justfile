set shell := ["bash", "-uc"]

sdkv2 := "all,pqc_all,sdk-v2,unsafe-debug"
sdkv3 := "all,pqc_all,sdk-v3,unsafe-debug"
sdkv4 := "all,pqc_all,vector,sdk-v4,unsafe-debug"
sdkv2_int := "all,pqc_all,sdk-v2,unsafe-debug,integration-tests"
sdkv3_int := "all,pqc_all,sdk-v3,unsafe-debug,integration-tests"
sdkv4_int := "all,pqc_all,vector,sdk-v4,unsafe-debug,integration-tests"
integration_tests := "test_fireblocks_integration test_privy_integration test_turnkey_integration test_vault_integration test_aws_kms_integration test_aws_kms_pqc_integration test_gcp_kms_integration test_gcp_kms_pqc_integration test_fordefi_integration"
sdkv4_integration_tests := integration_tests + " test_vector_integration"

# The Ledger backend's recipes live with its code. See the forwarders below.
mod ledger 'rust/src/ledger/justfile'

default:
    @just --list

# Format and lint
fmt: rust-fmt ts-fmt py-fmt go-fmt kotlin-fmt

# Build
build: rust-build ts-build py-build go-build kotlin-build

# Unit tests
test: rust-test ts-test py-test go-test kotlin-test

# Integration tests
test-integration: rust-test-integration ts-test-integration py-test-integration go-test-integration

# All tests
test-all: test test-integration

# ===========================================================
# =========================== Rust ==========================
# ===========================================================

[working-directory: 'rust']
rust-fmt:
    cargo fmt
    cargo clippy --all-targets --no-default-features --features {{ sdkv2_int }} -- -D warnings
    cargo clippy --all-targets --no-default-features --features {{ sdkv3_int }} -- -D warnings
    cargo clippy --all-targets --no-default-features --features {{ sdkv4_int }} -- -D warnings

[working-directory: 'rust']
rust-build:
    cargo build --no-default-features --features all,pqc_all,sdk-v2
    cargo build --no-default-features --features all,pqc_all,sdk-v3
    cargo build --no-default-features --features all,pqc_all,vector,sdk-v4

[working-directory: 'rust']
rust-test:
    cargo test --no-default-features --features {{ sdkv2 }}
    cargo test --no-default-features --features {{ sdkv3 }}
    cargo test --no-default-features --features {{ sdkv4 }}

# ── Ledger hardware-wallet backend ─────────────────────────────────────────
#
# The recipes live in rust/src/ledger/justfile, next to the code they drive.
# Reach them directly as `just ledger::test`, `just ledger::diagnose` and so
# on; `just --list ledger` shows them all.
#
# The forwarders below keep the original command names working.

rust-test-ledger:
    @just ledger::test

rust-ledger-open-app:
    @just ledger::open-app

rust-which-remote-wallet:
    @just ledger::which-remote-wallet

rust-ledger-hw-test name:
    @just ledger::hw-test "{{ name }}"

rust-ledger-hw-reconnect:
    @just ledger::hw-reconnect

rust-ledger-diagnose:
    @just ledger::diagnose

rust-test-ledger-conformance:
    @just ledger::test-conformance

rust-ledger-evidence model:
    @just ledger::evidence "{{ model }}"

[working-directory: 'rust']
rust-test-integration:
    #!/usr/bin/env bash
    set -euo pipefail

    VAULT_PID=""

    cleanup() {
        if [ -n "$VAULT_PID" ]; then
            echo "Stopping Vault dev server..."
            kill "$VAULT_PID" 2>/dev/null || true
            wait "$VAULT_PID" 2>/dev/null || true
        fi
        pkill -f "vault server -dev" 2>/dev/null || true
    }
    trap cleanup EXIT

    # Kill any existing vault dev server
    pkill -f "vault server -dev" 2>/dev/null || true

    # Load env vars from .env file
    if [ -f ../.env ]; then
        set -a
        source ../.env
        set +a
    fi

    # Start Vault in dev mode
    echo "Starting Vault dev server..."
    vault server -dev -dev-root-token-id="root" &
    VAULT_PID=$!

    # Set Vault environment variables
    export VAULT_ADDR='http://127.0.0.1:8200'
    export VAULT_TOKEN='root'

    # Wait for Vault API
    echo "Waiting for Vault to be ready..."
    for i in {1..10}; do
        if vault status > /dev/null 2>&1; then
            echo "Vault is ready!"
            break
        fi
        [[ $i -eq 10 ]] && { echo "Error: Vault not available"; exit 1; }
        sleep 1
    done

    # Setup transit engine and test key
    vault secrets enable transit >/dev/null 2>&1 || true
    vault write transit/restore/solana-test-key backup=@"src/tests/vault-test-key.b64" >/dev/null 2>&1 || true

    # Run integration tests
    echo "Running integration tests..."
    for test in {{ integration_tests }}; do
        cargo test --no-default-features --features {{ sdkv2_int }} "tests::${test}::"
    done
    for test in {{ integration_tests }}; do
        cargo test --no-default-features --features {{ sdkv3_int }} "tests::${test}::"
    done
    for test in {{ sdkv4_integration_tests }}; do
        cargo test --no-default-features --features {{ sdkv4_int }} "tests::${test}::"
    done

# ===========================================================
# ======================== TypeScript =======================
# ===========================================================

[working-directory: 'typescript']
ts-fmt:
    pnpm lint:fix
    pnpm format

[working-directory: 'typescript']
ts-build:
    pnpm build

[working-directory: 'typescript']
ts-test:
    pnpm test:unit

# Tree-shake verification (requires build first)
[working-directory: 'typescript']
ts-treeshake: ts-build
    pnpm test:treeshakability
    node scripts/test-treeshake-umbrella.mjs

[working-directory: 'typescript']
ts-test-integration:
    #!/usr/bin/env bash
    set -euo pipefail

    VAULT_PID=""

    cleanup() {
        if [ -n "$VAULT_PID" ]; then
            echo "Stopping Vault dev server..."
            kill "$VAULT_PID" 2>/dev/null || true
            wait "$VAULT_PID" 2>/dev/null || true
        fi
        pkill -f "vault server -dev" 2>/dev/null || true
    }
    trap cleanup EXIT

    pkill -f "vault server -dev" 2>/dev/null || true

    # Load env vars from .env file
    if [ -f ../.env ]; then
        set -a
        source ../.env
        set +a
    fi

    echo "Starting Vault dev server..."
    vault server -dev -dev-root-token-id="root" &
    VAULT_PID=$!

    # Set Vault environment variables
    export VAULT_ADDR='http://127.0.0.1:8200'
    export VAULT_TOKEN='root'

    echo "Waiting for Vault to be ready..."
    for i in {1..10}; do
        if vault status > /dev/null 2>&1; then
            echo "Vault is ready!"
            break
        fi
        [[ $i -eq 10 ]] && { echo "Error: Vault not available"; exit 1; }
        sleep 1
    done

    vault secrets enable transit >/dev/null 2>&1 || true
    vault write transit/restore/solana-test-key backup=@"../rust/src/tests/vault-test-key.b64" >/dev/null 2>&1 || true

    echo "Running TypeScript integration tests..."
    pnpm -F @solana/keychain-fireblocks -F @solana/keychain-fordefi -F @solana/keychain-privy -F @solana/keychain-turnkey -F @solana/keychain-utila -F @solana/keychain-vault -F @solana/keychain-vector test:integration

# ===========================================================
# ========================== Python =========================
# ===========================================================

[private]
[working-directory: 'python']
_py-install:
    #!/usr/bin/env bash
    set -euo pipefail
    [ -d .venv ] || python3 -m venv .venv
    .venv/bin/pip install --quiet -e '.[dev]' -c requirements.txt

# Regenerate the Python lockfile (requirements.txt) from pyproject.toml
[working-directory: 'python']
py-lock:
    #!/usr/bin/env bash
    set -euo pipefail
    [ -d .venv ] || python3 -m venv .venv
    .venv/bin/pip install --quiet uv
    .venv/bin/python -m uv pip compile pyproject.toml --extra dev --universal --python-version 3.10 -o requirements.txt

[working-directory: 'python']
py-fmt: _py-install
    .venv/bin/ruff format .
    .venv/bin/ruff check --fix .
    .venv/bin/mypy

[working-directory: 'python']
py-build: _py-install
    .venv/bin/python -m build

[working-directory: 'python']
py-test: _py-install
    .venv/bin/pytest

[working-directory: 'python']
py-test-integration: _py-install
    #!/usr/bin/env bash
    set -euo pipefail

    VAULT_PID=""

    cleanup() {
        if [ -n "$VAULT_PID" ]; then
            echo "Stopping Vault dev server..."
            kill "$VAULT_PID" 2>/dev/null || true
            wait "$VAULT_PID" 2>/dev/null || true
        fi
        pkill -f "vault server -dev" 2>/dev/null || true
    }
    trap cleanup EXIT

    pkill -f "vault server -dev" 2>/dev/null || true

    # Load env vars from .env file (shared across all languages)
    if [ -f ../.env ]; then
        set -a
        source ../.env
        set +a
    fi

    echo "Starting Vault dev server..."
    vault server -dev -dev-root-token-id="root" &
    VAULT_PID=$!

    export VAULT_ADDR='http://127.0.0.1:8200'
    export VAULT_TOKEN='root'

    echo "Waiting for Vault to be ready..."
    for i in {1..10}; do
        if vault status > /dev/null 2>&1; then
            echo "Vault is ready!"
            break
        fi
        [[ $i -eq 10 ]] && { echo "Error: Vault not available"; exit 1; }
        sleep 1
    done

    # Restore the SAME shared transit test key used by the other integration suites.
    vault secrets enable transit >/dev/null 2>&1 || true
    vault write transit/restore/solana-test-key backup=@"../rust/src/tests/vault-test-key.b64" >/dev/null 2>&1 || true
    export VAULT_KEY_NAME="${VAULT_KEY_NAME:-solana-test-key}"

    echo "Running Python integration tests..."
    KEYCHAIN_INTEGRATION_REQUIRE_RUN=1 .venv/bin/pytest -m integration tests/integration

# ===========================================================
# ============================ Go ===========================
# ===========================================================

[working-directory: 'go']
go-fmt:
    #!/usr/bin/env bash
    set -euo pipefail
    gofmt -l -w .
    lint=false
    command -v golangci-lint >/dev/null 2>&1 && lint=true
    $lint || echo "note: golangci-lint not installed; running gofmt + go vet only"
    for mod in $(find . -name go.mod | sort); do
        dir=$(dirname "$mod")
        (cd "$dir" && go vet ./...)
        if $lint; then (cd "$dir" && golangci-lint run ./...); fi
    done

[working-directory: 'go']
go-build:
    #!/usr/bin/env bash
    set -euo pipefail
    for mod in $(find . -name go.mod | sort); do
        (cd "$(dirname "$mod")" && go build ./...)
    done

[working-directory: 'go']
go-test:
    #!/usr/bin/env bash
    set -euo pipefail
    for mod in $(find . -name go.mod | sort); do
        (cd "$(dirname "$mod")" && go test -race -count=1 ./...)
    done

[working-directory: 'go']
go-test-integration:
    #!/usr/bin/env bash
    set -euo pipefail

    VAULT_PID=""

    cleanup() {
        if [ -n "$VAULT_PID" ]; then
            echo "Stopping Vault dev server..."
            kill "$VAULT_PID" 2>/dev/null || true
            wait "$VAULT_PID" 2>/dev/null || true
        fi
        pkill -f "vault server -dev" 2>/dev/null || true
    }
    trap cleanup EXIT

    pkill -f "vault server -dev" 2>/dev/null || true

    # Load env vars from .env file (shared across all languages)
    if [ -f ../.env ]; then
        set -a
        source ../.env
        set +a
    fi

    echo "Starting Vault dev server..."
    vault server -dev -dev-root-token-id="root" &
    VAULT_PID=$!

    export VAULT_ADDR='http://127.0.0.1:8200'
    export VAULT_TOKEN='root'

    echo "Waiting for Vault to be ready..."
    for i in {1..10}; do
        if vault status > /dev/null 2>&1; then
            echo "Vault is ready!"
            break
        fi
        [[ $i -eq 10 ]] && { echo "Error: Vault not available"; exit 1; }
        sleep 1
    done

    # Restore the SAME shared transit test key used by the other integration suites.
    vault secrets enable transit >/dev/null 2>&1 || true
    vault write transit/restore/solana-test-key backup=@"../rust/src/tests/vault-test-key.b64" >/dev/null 2>&1 || true

    echo "Running Go integration tests..."
    for mod in $(find . -name go.mod | sort); do
        (cd "$(dirname "$mod")" && go test -tags=integration ./...)
    done

# ===========================================================
# ========================== Kotlin =========================
# ===========================================================

# Gradle 9.7.1, the version kotlin-ci.yml pins.

[working-directory: 'kotlin']
kotlin-fmt:
    gradle spotlessApply

[working-directory: 'kotlin']
kotlin-check:
    gradle spotlessCheck test

[working-directory: 'kotlin']
kotlin-build:
    gradle installDist

[working-directory: 'kotlin']
kotlin-test:
    gradle test

# ===========================================================
# ========================= Release =========================
# ===========================================================

# Show branch workflow guidance
branch-info:
    @echo "Branch Workflow:"
    @echo "  main                → Integration branch (audited + unaudited commits)"
    @echo "  feat/*,fix/*,chore/* → Topic branches from main"
    @echo "  hotfix/*            → Urgent fixes from deployed stable tag"
    @echo ""
    @echo "Releasing:"
    @echo "  Stable/Beta/RC: checkout main, run 'just release'"
    @echo "  Pre-release versions use semver suffixes (e.g. 2.3.0-beta.1)"
    @echo "  Hotfix: run 'just hotfix' from deployed stable tag, then run 'just release' from hotfix/*"

# Prepare a new release (run from main or hotfix/*; use semver pre-release suffixes for beta/rc)
[confirm("Start release process?")]
[working-directory: 'rust']
release: _check-release-tools
    #!/usr/bin/env bash
    set -euo pipefail

    current_branch=$(git rev-parse --abbrev-ref HEAD)
    case "$current_branch" in
        main|hotfix/*) ;;
        *)
            echo "Error: Releases must be prepared from main or hotfix/* (current branch: $current_branch)"
            exit 1
            ;;
    esac

    current_version=$(cargo metadata --no-deps --format-version 1 | jq -r '.packages[0].version')
    echo "Current version: ${current_version}"

    read -p "New version: " version
    [ -z "$version" ] && { echo "Version required"; exit 1; }

    echo "Updating to $version..."
    cargo set-version "$version"

    git add Cargo.toml

    echo ""
    echo "Release prepared! Next steps:"
    echo "  1. git commit -m 'chore: release v$version'"
    echo "  2. git push origin HEAD"
    if [[ "$current_branch" == hotfix/* ]]; then
        echo "  3. Trigger 'Publish Rust Crate' workflow from this hotfix branch"
        echo "  4. Trigger 'Publish TypeScript Packages' workflow from this hotfix branch (if needed)"
        echo "  5. Merge hotfix back to main"
    else
        echo "  3. Trigger 'Publish Rust Crate' workflow from main"
    fi

# Start a hotfix branch from a deployed stable tag
hotfix name='' base_tag='':
    #!/usr/bin/env bash
    set -euo pipefail

    if [ -z "{{name}}" ]; then
        read -p "Hotfix branch name (without 'hotfix/'): " name
        [ -z "$name" ] && { echo "Name required"; exit 1; }
    else
        name="{{name}}"
    fi

    name="${name#hotfix/}"
    branch_name="hotfix/$name"

    git fetch --tags origin

    latest_tag=$(git tag -l "v*" --sort=-version:refname | head -1)
    if [ -z "{{base_tag}}" ]; then
        read -p "Base deployed tag [$latest_tag]: " base_tag
        base_tag="${base_tag:-$latest_tag}"
    else
        base_tag="{{base_tag}}"
    fi

    if [ -z "$base_tag" ]; then
        echo "Error: Base tag required"
        exit 1
    fi

    if ! git rev-parse -q --verify "refs/tags/$base_tag" >/dev/null; then
        if [[ "$base_tag" != v* ]] && git rev-parse -q --verify "refs/tags/v$base_tag" >/dev/null; then
            base_tag="v$base_tag"
        else
            echo "Error: Tag '$base_tag' not found"
            exit 1
        fi
    fi

    # Check if branch already exists
    if git show-ref --verify --quiet "refs/heads/$branch_name"; then
        echo "Branch $branch_name already exists"
        read -p "Switch to it? [y/N] " switch
        if [[ "$switch" =~ ^[Yy]$ ]]; then
            git checkout "$branch_name"
        fi
    elif git show-ref --verify --quiet "refs/remotes/origin/$branch_name"; then
        echo "Remote branch origin/$branch_name already exists"
        read -p "Create local tracking branch? [y/N] " track
        if [[ "$track" =~ ^[Yy]$ ]]; then
            git checkout -b "$branch_name" --track "origin/$branch_name"
        fi
    else
        read -p "Create branch $branch_name from tag $base_tag? [y/N] " create
        if [[ "$create" =~ ^[Yy]$ ]]; then
            git checkout -b "$branch_name" "$base_tag"
            echo ""
            echo "Created $branch_name from tag $base_tag"
        else
            echo "Aborted"
            exit 0
        fi
    fi

    echo ""
    echo "Next steps:"
    echo "  1. Apply your hotfix commits on $branch_name"
    echo "  2. Run 'just release' (and 'just release-ts' if needed) on $branch_name"
    echo "  3. Commit and push $branch_name"
    echo "  4. Trigger publish workflows from $branch_name"
    echo "  5. Merge $branch_name back to main"

# Bump TypeScript package versions and prepare for release (run from main or hotfix/*)
[confirm("This will bump all TypeScript package versions. Continue?")]
[working-directory: 'typescript']
release-ts: _check-ts-release
    #!/usr/bin/env bash
    set -euo pipefail

    current_branch=$(git rev-parse --abbrev-ref HEAD)
    case "$current_branch" in
        main|hotfix/*) ;;
        *)
            echo "Error: TypeScript releases must be prepared from main or hotfix/* (current branch: $current_branch)"
            exit 1
            ;;
    esac

    current_version=$(node -p "require('./packages/keychain/package.json').version")
    echo "Current version: ${current_version}"

    read -p "New version: " version
    [ -z "$version" ] && { echo "Version required"; exit 1; }

    echo "Updating to $version..."

    # Update version in all packages
    PACKAGES="core aws-kms cdp dfns fireblocks fordefi gcp-kms memory openfort para privy turnkey utila vault keychain kit-plugin test-utils crossmint pqc vector"
    for pkg in $PACKAGES; do
        echo "  Updating packages/${pkg}..."
        cd packages/${pkg}
        npm version "$version" --no-git-tag-version
        cd ../..
    done

    # Update root workspace version
    npm version "$version" --no-git-tag-version

    git add .

    echo ""
    echo "==> Checking npm registry for each target package..."
    MISSING=""
    for pkg in $PACKAGES; do
        [ "$pkg" = "test-utils" ] && continue
        if [ "$pkg" = "keychain" ]; then NPM_NAME="@solana/keychain"
        else NPM_NAME="@solana/keychain-$pkg"; fi
        if npm view "$NPM_NAME" version >/dev/null 2>&1; then
            echo "  [ok] $NPM_NAME exists on npm"
        else
            echo "  [warn] $NPM_NAME not found on npm — needs first-publish by an org maintainer"
            MISSING="$MISSING $NPM_NAME"
        fi
    done
    if [ -n "$MISSING" ]; then
        echo ""
        echo "==> WARNING: the following packages need a manual first-publish before CI can publish them:"
        echo "   $MISSING"
        echo ""
        echo "   For each, after building the workspace:"
        echo "     cd typescript/packages/<name> && npm publish --access public"
        echo "   Then verify with 'npm view <NPM_NAME>' before triggering CI."
        echo ""
        read -p "Continue with version bump anyway? [y/N] " ok
        [[ "$ok" =~ ^[Yy]$ ]] || exit 1
    fi

    echo ""
    echo "TypeScript release prepared! Next steps:"
    echo "  1. git commit -m 'chore(ts): release v$version'"
    echo "  2. git push origin HEAD"
    if [[ "$current_branch" == hotfix/* ]]; then
        echo "  3. Trigger 'Publish TypeScript Packages' workflow from this hotfix branch"
        echo "  4. Merge hotfix back to main"
    else
        echo "  3. Trigger 'Publish TypeScript Packages' workflow in GitHub Actions"
    fi

# Trigger TypeScript publish workflow and watch until it finishes.
# Pass a single package name, or "all" (default). For partial recovery,
# trigger one run per package via the GitHub Actions UI or repeated calls.
publish-ts package="all" branch="":
    #!/usr/bin/env bash
    set -euo pipefail
    command -v gh >/dev/null || { echo "Install gh: https://cli.github.com"; exit 1; }
    valid="all core aws-kms cdp crossmint dfns fireblocks fordefi gcp-kms memory openfort para privy turnkey utila vault keychain pqc vector"
    if ! echo " $valid " | grep -q " {{package}} "; then
        echo "Error: invalid package '{{package}}'. Valid: $valid"
        exit 1
    fi
    ref="{{branch}}"
    [ -z "$ref" ] && ref=$(git rev-parse --abbrev-ref HEAD)
    case "$ref" in
        main|hotfix/*) ;;
        *) echo "Error: publish-ts must run from main or hotfix/* (got: $ref)"; exit 1 ;;
    esac
    echo "==> Triggering TypeScript publish (package={{package}}, ref=$ref)"
    before=$(gh run list --workflow=typescript-publish.yml --limit 1 --json databaseId -q '.[0].databaseId')
    gh workflow run typescript-publish.yml --ref "$ref" \
        -f package="{{package}}" \
        -f publish-to-npm=true \
        -f create-github-release=true
    for _ in {1..15}; do
        sleep 2
        run_id=$(gh run list --workflow=typescript-publish.yml --limit 1 --json databaseId -q '.[0].databaseId')
        [ "$run_id" != "$before" ] && break
    done
    echo "==> Watching run $run_id (https://github.com/solana-foundation/solana-keychain/actions/runs/$run_id)"
    gh run watch "$run_id" --exit-status

[private]
_check-ts-release:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -n "$(git status --porcelain)" ]; then
        echo "Error: Working directory not clean"
        exit 1
    fi

[private]
_check-release-tools:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -n "$(git status --porcelain)" ]; then
        echo "Error: Working directory not clean"
        exit 1
    fi
    command -v cargo-set-version >/dev/null || { echo "Install: cargo install cargo-edit"; exit 1; }

# Prepare the Go signer modules for publishing: after tagging and pushing
# go/core/{{version}} and go/testutils/{{version}}, this drops the in-repo
# replace directives and pins the real released versions (replace directives
# are ignored when a module is consumed as a dependency, so a module is only
# publishable once its requires resolve on the proxy). Tag the signer modules
# after committing the result.
[working-directory: 'go']
go-release-prep version:
    #!/usr/bin/env bash
    set -euo pipefail
    for mod in signers/*/go.mod; do
        dir=$(dirname "$mod")
        echo "==> $dir"
        (cd "$dir" && \
            go mod edit \
                -dropreplace=github.com/solana-foundation/solana-keychain/go/core/v2 \
                -dropreplace=github.com/solana-foundation/solana-keychain/go/testutils/v2 \
                -require=github.com/solana-foundation/solana-keychain/go/core/v2@{{version}} \
                -require=github.com/solana-foundation/solana-keychain/go/testutils/v2@{{version}} && \
            go mod tidy)
    done
    # go/pqc is never tagged and keeps its replace directive, but its users
    # resolve go/core from the required version: keep it on the release.
    echo "==> pqc"
    (cd pqc && \
        go mod edit -require=github.com/solana-foundation/solana-keychain/go/core/v2@{{version}} && \
        go mod tidy)
