#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Update a copy-installed Tikpilot² in place.
#
#   bash tools/update.sh              latest main branch
#   bash tools/update.sh v1.1.0       a particular release
#   bash tools/update.sh BRANCH       a particular branch
#   bash tools/update.sh ~/panel.tar.gz   from a local archive, no internet
#   bash tools/update.sh --check      only say what is available
#
# Without the script on disk yet, from the panel directory:
#
#   curl -fsSL https://raw.githubusercontent.com/rollopack/tikpilot2/main/tools/update.sh \
#       | bash
#
# Why this script exists: the panel is installed by copying files, not with
# git, so "git pull" is not an option and replacing directories by hand is
# easy to get wrong. Here the order is fixed: keep a copy, replace the code,
# restart, check, and roll back if the panel did not come up.
#
# What it never touches: data/ (database, keys, backups) and .env.
# Every update requires confirmation from an interactive terminal.
# ---------------------------------------------------------------------------
set -euo pipefail

REPO="rollopack/tikpilot2"

# The script can update itself, but bash reads it as it runs. Replacing the
# on-disk file mid-run could break parsing, so restart from a temporary copy.
#
# When piped from curl, there is no on-disk script to replace. It is read from
# the network, so continue in the current directory without making a copy.
if [ "${TIKPILOT_UPDATE_COPY:-}" != "1" ]; then
    if [ -f "$0" ]; then
        SELF="$(mktemp "${TMPDIR:-/tmp}/tikpilot-update.XXXXXX")"
        cat "$0" > "$SELF"
        TIKPILOT_UPDATE_COPY=1 \
        TIKPILOT_UPDATE_ROOT="$(cd "$(dirname "$0")/.." && pwd)" \
        TIKPILOT_UPDATE_SELF="$SELF" \
            exec bash "$SELF" "$@"
    fi
    TIKPILOT_UPDATE_ROOT="$PWD"
    TIKPILOT_UPDATE_SELF=""
fi

ROOT="${TIKPILOT_UPDATE_ROOT:?}"
SELF="${TIKPILOT_UPDATE_SELF:-}"

say()  { echo "==> $*"; }
die()  { echo "ERROR: $*" >&2; exit 1; }

cd "$ROOT"
[ -f app/main.py ] && [ -f app/__init__.py ] \
    || die "$ROOT does not look like a Tikpilot² directory"

# --- requested target --------------------------------------------------------
WANT="main"
CHECK=0
FORCE=0
for arg in "$@"; do
    case "$arg" in
        --check) CHECK=1 ;;
        --force) FORCE=1 ;;
        -*)      die "unknown option $arg" ;;
        *)       WANT="$arg" ;;
    esac
done

CURRENT="$(sed -n 's/^__version__ *= *"\(.*\)"/\1/p' app/__init__.py | head -1)"
[ -n "$CURRENT" ] || die "cannot read the installed version"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/tikpilot-src.XXXXXX")"
cleanup() { rm -rf "$WORK"; rm -f "$SELF"; }
trap cleanup EXIT

# The target may also be a local archive. This supports offline servers
# without maintaining a separate update script.
if [ -n "$WANT" ] && [ -f "$WANT" ]; then
    cp "$WANT" "$WORK/src.tar.gz"
    SOURCE="local archive"
else
    TAG="$WANT"

    # Release tags use the `v` prefix, while the version in the code does not.
    # For release checks, compare them before downloading the source archive.
    #
    # `--check` reports both versions even when they match: it answers what is
    # available rather than whether an update needs to be installed.
    if [ "$CHECK" = "1" ]; then
        if ! VERSION_SOURCE="$(curl -fsSL \
                "https://raw.githubusercontent.com/$REPO/$TAG/app/__init__.py" \
                2>/dev/null)"; then
            die "could not read the app version from $TAG"
        fi
        AVAILABLE="$(printf '%s\n' "$VERSION_SOURCE" \
            | sed -n 's/^__version__ *= *"\(.*\)"/\1/p' | head -1)"
        [ -n "$AVAILABLE" ] || die "could not parse the app version from $TAG"
        echo "    installed: $CURRENT"
        echo "    available: $AVAILABLE ($TAG)"
        case "$TAG" in
            v[0-9]*)
                [ "${TAG#v}" != "$CURRENT" ] \
                    || say "This is the latest release"
                ;;
        esac
        exit 0
    fi

    # Try a release tag first, then a branch. The same argument therefore
    # supports both releases and branches.
    say "Downloading $TAG"
    if curl -fsSL -o "$WORK/src.tar.gz" \
            "https://github.com/$REPO/archive/refs/tags/$TAG.tar.gz" 2>/dev/null; then
        SOURCE="$TAG"
    elif curl -fsSL -o "$WORK/src.tar.gz" \
            "https://github.com/$REPO/archive/refs/heads/$TAG.tar.gz" 2>/dev/null; then
        SOURCE="branch $TAG"
        # A branch can contain new code without changing the app version, so
        # always install it.
        FORCE=1
    else
        die "could not download $TAG: no such tag or branch"
    fi
fi

tar xzf "$WORK/src.tar.gz" -C "$WORK" \
    || die "the archive is broken"

SRC=""
for candidate in "$WORK"/*/; do
    [ -f "$candidate/app/main.py" ] && SRC="${candidate%/}" && break
done
# The panel archive nests its files differently from GitHub archives. Locate
# the source directory by its app/main.py file rather than relying on its name.
# Validate it before replacement so a bad archive cannot damage a working copy.
[ -n "$SRC" ] || die "the archive has no app/main.py inside"

# Read the version from the source itself so the final message remains
# accurate even if a release tag does not match the version in the code.
TARGET="$(sed -n 's/^__version__ *= *"\(.*\)"/\1/p' "$SRC/app/__init__.py" | head -1)"
TARGET="${TARGET:-${TAG:-?}}"
echo "    installed: $CURRENT"
echo "    available: $TARGET  ($SOURCE)"

if [ "$CHECK" = "1" ]; then
    exit 0
fi
if [ "$TARGET" = "$CURRENT" ] && [ "$FORCE" = "0" ]; then
    say "Already up to date, nothing to do"
    exit 0
fi

confirm_update() {
    local answer

    if ! exec 3<>/dev/tty; then
        die "an interactive terminal is required to confirm this update"
    fi
    printf 'Apply this update? [y/N] ' >&3
    if ! IFS= read -r answer <&3; then
        exec 3>&-
        die "could not read update confirmation"
    fi
    exec 3>&-

    case "$answer" in
        y|Y|yes|YES|Yes) ;;
        *) say "Update cancelled"; exit 0 ;;
    esac
}

confirm_update

# --- backup for rollback -----------------------------------------------------
BACKUP="$ROOT/.update-backup"
rm -rf "$BACKUP"
mkdir -p "$BACKUP"

# Copy every item in the archive except settings and data. Derive the list
# from the archive so new files are included automatically.
ITEMS=""
for path in "$SRC"/* "$SRC"/.[!.]*; do
    [ -e "$path" ] || continue
    name="$(basename "$path")"
    case "$name" in
        .env|data|.venv|.git|.github) continue ;;
    esac
    ITEMS="$ITEMS $name"
    [ -e "$ROOT/$name" ] && cp -R "$ROOT/$name" "$BACKUP/$name"
done
[ -n "$ITEMS" ] || die "nothing to copy from the archive"

restore() {
    say "Rolling back"
    for name in $ITEMS; do
        rm -rf "$ROOT/$name"
        [ -e "$BACKUP/$name" ] && cp -R "$BACKUP/$name" "$ROOT/$name"
    done
}

# --- replace application files ----------------------------------------------
say "Replacing the code"
for name in $ITEMS; do
    # Remove old directories before copying so deleted files do not linger.
    # Data and .env are excluded from ITEMS.
    rm -rf "$ROOT/$name"
    cp -R "$SRC/$name" "$ROOT/$name"
done

# --- install changed dependencies -------------------------------------------
if ! cmp -s "$BACKUP/requirements.txt" "$ROOT/requirements.txt"; then
    if [ -x "$ROOT/.venv/bin/python" ]; then
        say "Dependencies changed, installing"
        "$ROOT/.venv/bin/python" -m pip install -q -r "$ROOT/requirements.txt" \
            || { restore; die "pip failed; rolled back"; }
    else
        say "Dependencies changed; no .venv found. Install them manually."
    fi
fi

# --- restart service ---------------------------------------------------------
PLIST="/Library/LaunchDaemons/ru.tikpilot.panel.plist"
UNIT="/etc/systemd/system/tikpilot.service"

restart() {
    if [ -f "$PLIST" ]; then
        sudo launchctl kickstart -k system/ru.tikpilot.panel
    elif [ -f "$UNIT" ]; then
        sudo systemctl restart tikpilot
    else
        return 1
    fi
}

show_post_update_steps() {
    say "Restore executable permissions on shell scripts if needed:"
    printf '    sudo chmod +x check-data.sh check.sh install-ubuntu.sh '
    printf 'migrate-from-rosmanager.sh restore-data.sh restore-panel.sh '
    printf 'run.sh tools/update.sh\n'
    say "Restart Tikpilot² after fixing permissions:"
    printf '    sudo systemctl restart tikpilot\n'
    printf '    # launchd: sudo launchctl kickstart -k system/ru.tikpilot.panel\n'
}

if restart; then
    :
else
    say "No service found; restart the panel yourself"
    say "The code is updated to $TARGET"
    show_post_update_steps
    exit 0
fi

# --- verify the panel started -----------------------------------------------
# Read the port from .env in case it differs from the default 8080. Otherwise,
# a healthy panel on a custom port could be incorrectly rolled back.
PORT="$(sed -n 's/^ *PORT *= *\([0-9][0-9]*\).*/\1/p' "$ROOT/.env" 2>/dev/null | tail -1)"
PORT="${PORT:-8080}"

say "Waiting for the panel on port $PORT"
ALIVE=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    if curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then
        ALIVE=1
        break
    fi
    sleep 2
done

if [ "$ALIVE" = "0" ]; then
    restore
    restart || true
    echo ""
    die "the panel did not start; rolled back to $CURRENT. Check data/panel.log"
fi

if [ "$CURRENT" = "$TARGET" ]; then
    say "Done: $TARGET ($SOURCE)"
else
    say "Done: $CURRENT -> $TARGET ($SOURCE)"
fi
say "The previous code is in .update-backup; remove it when you are sure."
show_post_update_steps
