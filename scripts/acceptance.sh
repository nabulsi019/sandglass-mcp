#!/usr/bin/env bash
# Acceptance test (#195): Sandglass as a user gets it, end to end.
#
#     scripts/acceptance.sh
#
# Run from a checkout, on a machine with Docker, uv, git, python3 and Chrome
# (CI: .github/workflows/acceptance.yml, on a clean ubuntu-latest runner, as
# a normal user). Every step says what it checks, and the run stops at the
# first wrong result:
#
#   1. wheel     build the wheel, install it in a fresh venv OUTSIDE the
#                checkout, `sandglass --version` is the pyproject version
#   2. image     build the sandbox image (the wheel can't build it) and our
#                test packages and test repositories (no network for them)
#   3. doctor    through the installed `sandglass serve`: Docker running, the
#                image present, the version, and checkout: false
#   4. package   `sandglass scan pypi:sandglass-test-notes@1.0.0 --pdf`:
#                exit 0, CLEAN in the JSON report
#   5. pdf       that scan's PDF exists and starts with %PDF (no engine, or
#                Chrome refusing to start, fails the step: never skipped)
#   6. repo      `sandglass scan github:sandglass-test/notes-repo@<commit>`:
#                exit 0, CLEAN; the commit is the test repository's HEAD and
#                must equal check_fixtures.py's EXPECTED_GIT_SCANS key
#   7. diff      `sandglass diff` of the postmark-style 1.0.0 and 2.0.0:
#                exit 1, exactly one record added (POST copy.example:80)
#   8. mcp       the same scan as step 4 through `sandglass serve`: the same
#                verdict and exit code as the CLI
#   9. batch     `sandglass batch` of two test packages: exit 0, exactly two
#                schema-3 rows (CLEAN and VIOLATIONS); the same command again
#                writes 0 rows; `sandglass batch export` writes a 3-line CSV
#  10. policy    `sandglass validate-policy` on the installed template: exit 0,
#                "valid"; on a copy without `network`: exit 2; and
#                `validate_policy` through `sandglass serve`: valid, a sha256,
#                no warnings
#  11. policy-score  `sandglass policy-score` on step 7's postmark 2.0.0 report
#                and its saved trace: exit 0, scored, exactly one domain
#                outside the policy
#
# Every Sandglass command is the wheel's, run from its own empty folder in a
# temp dir, so its reports land there (never in the checkout). Only our own
# test packages and repositories are scanned (--registry-dir), with the
# installed policy templates.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/sandglass-acceptance.XXXXXX")"
# (#237) The work folder's real path: on macOS mktemp gives /var/folders/...,
# but /var is a symlink to /private/var and Python reports the real path. It
# also drops the // a TMPDIR ending in / leaves. Every path below is built
# from it.
WORK="$(cd "$WORK" && pwd -P)"
VENV="$WORK/venv"
SG="$VENV/bin/sandglass"
REGISTRY="$ROOT/test_packages/dist"
CHECK=(python3 -I "$ROOT/scripts/acceptance_check.py")
PACKAGE="pypi:sandglass-test-notes@1.0.0"
TEST_REPO="sandglass-test/notes-repo"

STEP="setup"
SUMMARY=()

# The summary, one line per step, printed however the run ends.
finish() {
    local code=$?
    echo
    echo "===== acceptance summary ====="
    if [ ${#SUMMARY[@]} -gt 0 ]; then
        printf '%s\n' "${SUMMARY[@]}"
    fi
    if [ "$code" -eq 0 ]; then
        echo "acceptance: all ${#SUMMARY[@]} steps passed"
    else
        echo "FAIL $STEP (exit code $code); work folder: $WORK"
    fi
}
trap finish EXIT

step() {  # step <name> <what it checks>
    STEP="$1"
    echo
    echo "===== $1: $2 ====="
}

pass() {  # pass <detail>
    SUMMARY+=("PASS $STEP: $1")
    echo "PASS $STEP: $1"
}

die() {  # stderr, so it shows even inside $(...)
    echo "FAIL $STEP: $1" >&2
    exit 1
}

# The one file matching a glob, or fail.
only() {
    local matches=("$@")
    [ ${#matches[@]} -eq 1 ] && [ -e "${matches[0]}" ] || die "expected one file, found: ${matches[*]}"
    echo "${matches[0]}"
}

# A fresh, empty folder to run one Sandglass command from.
fresh() {
    mkdir "$WORK/$1"
    echo "$WORK/$1"
}

# ---------------------------------------------------------------------------
step wheel "build the wheel, install it outside the checkout, check the version"
VERSION="$("${CHECK[@]}" version "$ROOT/pyproject.toml")"
(cd "$ROOT" && uv build --wheel --out-dir "$WORK/dist")
WHEEL="$(only "$WORK"/dist/*.whl)"
python3 -m venv "$VENV"
"$VENV/bin/pip" install --quiet "$WHEEL"
got="$(cd "$WORK" && "$SG" --version)"
[ "$got" = "sandglass $VERSION" ] || die "expected 'sandglass $VERSION', got '$got'"
TEMPLATES="$(cd "$WORK" && "$VENV/bin/python" -I -c \
    'import sandglass, pathlib; print(pathlib.Path(sandglass.__file__).parent / "policy_templates")')"
# A real path check, not a text comparison (#237): symlinks can make the same
# folder look like two different paths.
"${CHECK[@]}" inside "$TEMPLATES" "$VENV" || die "sandglass was imported from $TEMPLATES, not from the venv"
pass "$got, installed in $VENV"

# ---------------------------------------------------------------------------
step image "build the sandbox image and our test packages and repositories"
docker build -t sandglass-sandbox "$ROOT"
(cd "$ROOT" && uv run python scripts/build_test_packages.py)
pass "image sandglass-sandbox built; test registry $REGISTRY"

# ---------------------------------------------------------------------------
step doctor "through the installed sandglass serve: Docker, image, version, not a checkout"
(cd "$(fresh doctor)" && "$VENV/bin/python" -I "$ROOT/scripts/acceptance_mcp.py" \
    doctor "$SG" "$REGISTRY" "$VERSION") || die "doctor's answer is wrong (see above)"
pass "Docker running, image present, version $VERSION, checkout false"

# ---------------------------------------------------------------------------
step package "sandglass scan $PACKAGE --pdf: exit 0, CLEAN"
PKG_DIR="$(fresh package)"
cli_exit=0
(cd "$PKG_DIR" && "$SG" scan "$PACKAGE" --registry-dir "$REGISTRY" \
    --policy "$TEMPLATES/read_only_folder.v1.yaml" --pdf) 2>&1 | tee "$WORK/package.log" || cli_exit=$?
[ "$cli_exit" -eq 0 ] || die "expected exit code 0, got $cli_exit"
PKG_JSON="$(only "$PKG_DIR"/reports/*.json)"
"${CHECK[@]}" report "$PKG_JSON" CLEAN || die "the report's verdict is wrong"
pass "exit 0, CLEAN ($(basename "$PKG_JSON"))"

# ---------------------------------------------------------------------------
step pdf "the scan's PDF exists and starts with %PDF"
PKG_PDF="${PKG_JSON%.json}.pdf"
if [ ! -f "$PKG_PDF" ]; then
    grep -F "PDF not written" "$WORK/package.log" || true
    die "no PDF next to $(basename "$PKG_JSON")"
fi
"${CHECK[@]}" pdf "$PKG_PDF" || die "not a PDF"
pass "$(basename "$PKG_PDF"): $(grep -o 'PDF made with [A-Za-z/]*' "$WORK/package.log" || echo 'written')"

# ---------------------------------------------------------------------------
step repo "sandglass scan github:$TEST_REPO@<commit>: exit 0, CLEAN"
commit="$(git --git-dir "$REGISTRY/git/$TEST_REPO.git" rev-parse HEAD)"
expected="$("${CHECK[@]}" git-key "$ROOT/scripts/check_fixtures.py" "$TEST_REPO")"
[ "$commit" = "$expected" ] || die "the test repository's HEAD $commit isn't EXPECTED_GIT_SCANS's $expected"
REPO_DIR="$(fresh repo)"
code=0
(cd "$REPO_DIR" && "$SG" scan "github:$TEST_REPO@$commit" --registry-dir "$REGISTRY" \
    --policy "$TEMPLATES/read_only_folder.v1.yaml") || code=$?
[ "$code" -eq 0 ] || die "expected exit code 0, got $code"
REPO_JSON="$(only "$REPO_DIR"/reports/*.json)"
"${CHECK[@]}" report "$REPO_JSON" CLEAN || die "the report's verdict is wrong"
pass "exit 0, CLEAN at $commit"

# ---------------------------------------------------------------------------
step diff "sandglass diff of the postmark-style 1.0.0 and 2.0.0: exit 1, one record added"
DIFF_DIR="$(fresh diff)"
code=0
(cd "$DIFF_DIR" && "$SG" diff npm:sandglass-test-postmark@1.0.0 npm:sandglass-test-postmark@2.0.0 \
    --policy "$TEMPLATES/listed_domains_only.v1.yaml" --registry-dir "$REGISTRY") || code=$?
[ "$code" -eq 1 ] || die "expected exit code 1 (behaviour added), got $code"
DIFF_JSON="$(only "$DIFF_DIR"/reports/*_diff_*.json)"
"${CHECK[@]}" diff "$DIFF_JSON" || die "the diff's records are wrong"
pass "exit 1, added exactly: tool-call request POST copy.example:80 (not allowed)"

# ---------------------------------------------------------------------------
step mcp "the same scan through sandglass serve: same verdict and exit code as the CLI"
(cd "$(fresh mcp)" && "$VENV/bin/python" -I "$ROOT/scripts/acceptance_mcp.py" \
    scan "$SG" "$REGISTRY" "$PACKAGE" "$TEMPLATES/read_only_folder.v1.yaml" "$cli_exit") \
    || die "sandglass serve and the CLI disagree (see above)"
pass "CLEAN, exit code $cli_exit, as the CLI"

# ---------------------------------------------------------------------------
step batch "sandglass batch of two test packages: two rows, a rerun writes none, a 3-line CSV"
BATCH_DIR="$(fresh batch)"
# The list holds the specs only; the policy is given with --policy.
printf '%s\n' "pypi:sandglass-test-notes@1.0.0" "npm:sandglass-test-postinstall@1.0.0" > "$BATCH_DIR/list.txt"
DATASET="$BATCH_DIR/dataset.jsonl"
for run in first second; do
    code=0
    (cd "$BATCH_DIR" && "$SG" batch list.txt --policy "$TEMPLATES/read_only_folder.v1.yaml" \
        --dataset "$DATASET" --registry-dir "$REGISTRY") 2>&1 | tee "$WORK/batch-$run.log" || code=$?
    [ "$code" -eq 0 ] || die "the $run batch run: expected exit code 0, got $code"
done
# The second run must find both rows already in the dataset.
grep -F "batch: 0 rows written, 2 skipped" "$WORK/batch-second.log" \
    || die "the second batch run wrote rows; expected 0 written, 2 skipped"
(cd "$BATCH_DIR" && "$SG" batch export "$DATASET" --output "$BATCH_DIR/dataset.csv") \
    || die "sandglass batch export failed"
"${CHECK[@]}" batch "$DATASET" "$BATCH_DIR/dataset.csv" || die "the dataset or its CSV is wrong"
pass "exit 0, 2 rows (CLEAN, VIOLATIONS), a rerun wrote 0, CSV of 3 lines"

# ---------------------------------------------------------------------------
step policy "sandglass validate-policy: the template valid, a copy without network invalid; validate_policy through serve"
POLICY_DIR="$(fresh policy)"
code=0
(cd "$POLICY_DIR" && "$SG" validate-policy "$TEMPLATES/read_only_folder.v1.yaml") \
    > "$WORK/policy-valid.log" 2>&1 || code=$?
cat "$WORK/policy-valid.log"
[ "$code" -eq 0 ] || die "the template: expected exit code 0, got $code"
grep -qx "valid" "$WORK/policy-valid.log" || die "the template: no \"valid\" line"
# A broken copy: the template without its network: block (up to the next blank line).
sed '/^network:/,/^$/d' "$TEMPLATES/read_only_folder.v1.yaml" > "$POLICY_DIR/no_network_key.yaml"
code=0
(cd "$POLICY_DIR" && "$SG" validate-policy "$POLICY_DIR/no_network_key.yaml") || code=$?
[ "$code" -eq 2 ] || die "the copy without network: expected exit code 2, got $code"
(cd "$POLICY_DIR" && "$VENV/bin/python" -I "$ROOT/scripts/acceptance_mcp.py" \
    validate "$SG" "$REGISTRY" "$TEMPLATES/read_only_folder.v1.yaml") \
    || die "validate_policy through sandglass serve is wrong (see above)"
pass "template valid (exit 0), copy without network invalid (exit 2), validate_policy: valid, sha256, no warnings"

# ---------------------------------------------------------------------------
step policy-score "sandglass policy-score on the postmark 2.0.0 report of the diff step: scored, one domain outside the policy"
SCORE_DIR="$(fresh policy-score)"
# The diff step scanned both versions; their traces are next to the reports.
SCORED_JSON="$(only "$DIFF_DIR"/reports/npm_sandglass-test-postmark_2.0.0_*.json)"
code=0
(cd "$SCORE_DIR" && "$SG" policy-score "$TEMPLATES/listed_domains_only.v1.yaml" "$SCORED_JSON" \
    --output "$SCORE_DIR/scores.jsonl") || code=$?
[ "$code" -eq 0 ] || die "expected exit code 0, got $code"
"${CHECK[@]}" policy-score "$SCORE_DIR/scores.jsonl" || die "the policy score is wrong"
pass "exit 0, scored: 1 domain outside the policy ($(basename "$SCORED_JSON"))"
