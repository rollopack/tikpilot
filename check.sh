#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# One command to verify a change.
#
#   ./check.sh          fast: tests without waits, translations, module imports
#   ./check.sh --all    full suite, including tests with real delays
#
# Fast mode skips tests marked slow: they wait for real events (device reboot,
# slow package download, scheduled launch), and elapsed time is part of what
# they verify. Run the full suite before release and in CI.
#
# Translation coverage is checked here as well as in tests, so missing strings
# are caught early.
# ---------------------------------------------------------------------------
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

export PYTHON_DOTENV_DISABLED=1

ALL=0
[ "${1:-}" = "--all" ] && ALL=1

PY=python3
[ -x .venv/bin/python ] && PY=.venv/bin/python

# Use an isolated data directory so checks never touch the working database.
# Remove only a directory created here; leave a user-provided DATA_DIR alone.
DATA_DIR_CREATED=0
if [ -z "${DATA_DIR:-}" ]; then
    DATA_DIR="$(mktemp -d)"
    DATA_DIR_CREATED=1
fi
export DATA_DIR
cleanup_data_dir() {
    if [ "$DATA_DIR_CREATED" -eq 1 ]; then
        rm -rf -- "$DATA_DIR"
    fi
}
trap cleanup_data_dir EXIT
export MONITOR_ENABLED=0
# Settings in the working .env can interfere: network restrictions block the
# test client, and the public address changes generated links.
export ADMIN_NETWORKS=""
export PUBLIC_BASE_URL=""

fail=0
step() { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
bad()  { printf '\033[1;31m [x]\033[0m %s\n' "$*"; fail=1; }
ok()   { printf '\033[1;32m [v]\033[0m %s\n' "$*"; }

step "Modules"
if $PY -c "import app.main" 2>/dev/null; then
    ok "import successful"
else
    bad "application import failed"
    $PY -c "import app.main"
fi

step "Translations"
$PY - <<'PY' || fail=1
from pathlib import Path

from app import i18n

i18n.load_catalogs()
problems = 0

for lang in ("en", "it"):
    missing = i18n.missing_translations(lang, Path("templates"))
    if missing:
        problems += len(missing)
        print(f" [x] missing {lang} translations: {len(missing)}")
        for line in missing[:10]:
            print("     " + line[:100])

browser_catalog = i18n.js_catalog("it")
untranslated = [
    text for text in i18n.js_strings()
    if browser_catalog.get(text) == text
]
if untranslated:
    problems += len(untranslated)
    print(f" [x] missing Italian browser-string translations: {len(untranslated)}")
    for line in untranslated[:10]:
        print("     " + line[:100])

if not problems:
    print(" [v] all translations present")
raise SystemExit(1 if problems else 0)
PY

step "Tests"
if [ "$ALL" = "1" ]; then
    $PY -m pytest -q -p no:cacheprovider || fail=1
else
    $PY -m pytest -q -p no:cacheprovider -m "not slow" || fail=1
    printf '\033[1;33m [!]\033[0m %s\n' "slow tests skipped; run ./check.sh --all before release"
fi

echo
if [ "$fail" = "0" ]; then
    printf '\033[1;32m========== checks passed ==========\033[0m\n'
else
    printf '\033[1;31m========== checks failed ==========\033[0m\n'
fi
exit "$fail"
