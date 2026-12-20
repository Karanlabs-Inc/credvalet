#!/bin/bash
#
# Builds the command line tool and the daemon, for a setup without the app.
#
#   scripts/build-cli.sh
#   SIGN_IDENTITY="Developer ID Application: Example (TEAMID)" scripts/build-cli.sh
#   ARCHS="arm64 x86_64" scripts/build-cli.sh
#
# The result is build/cli/<tool> and build/cli/<tool>d, side by side: the
# tool looks for the daemon next to itself when it sets up the background
# service (`<tool> service install`). Nothing is installed anywhere else.
#
# Both are prepared the way scripts/bundle-app.sh prepares the app, and for
# the same reasons, which that script gives in full:
#
# - Only the system's library folder is left on their search path. A
#   library put in one of the others would be loaded into the program that
#   holds the master key.
# - Both are signed with the hardened runtime, so that another program
#   running as you cannot attach a debugger to the daemon and read the
#   master key out of its memory. Without SIGN_IDENTITY the signature is ad
#   hoc: good for this Mac only, and new with every build, so the Keychain
#   will ask for your login password again after each rebuild. See
#   SECURITY.md.
#
# A plain `swift build` does neither.

set -euo pipefail

cd "$(dirname "$0")/.."

configuration="${CONFIGURATION:-release}"
identity="${SIGN_IDENTITY:--}"

# The names come from the one file that holds them.
brand() {
    sed -n "s/^ *public static let $1 = \"\\(.*\\)\"$/\\1/p" Sources/CredValetCore/Brand.swift
}
cli="$(brand cli)"
version="$(brand version)"
for value in "$cli" "$version"; do
    case "$value" in
        "" | */* | .*)
            echo "build-cli: could not read the names from Sources/CredValetCore/Brand.swift" >&2
            exit 1
            ;;
    esac
done
daemon="${cli}d"

# ARCHS="arm64 x86_64" builds each program for both kinds of Mac, which is
# what a release is. Without it they are built for this Mac only.
architectures=""
for architecture in ${ARCHS:-}; do
    case "$architecture" in
        arm64 | x86_64)
            architectures="$architectures --arch $architecture"
            ;;
        *)
            echo "build-cli: ARCHS can hold arm64 and x86_64, not $architecture" >&2
            exit 1
            ;;
    esac
done

# $architectures is a list of words on purpose, and is not quoted.
echo "Building $cli and $daemon $version ($configuration${ARCHS:+, $ARCHS})"
swift build -c "$configuration" $architectures --product "$cli"
swift build -c "$configuration" $architectures --product "$daemon"
bin="$(swift build -c "$configuration" $architectures --show-bin-path)"

out="build/cli"
rm -rf "$out"
mkdir -p "$out"
cp "$bin/$cli" "$out/$cli"
cp "$bin/$daemon" "$out/$daemon"

# Where the two programs look for libraries. The same rule as in
# scripts/bundle-app.sh: keep the two in step.
system_libraries="/usr/lib/swift"

# The LC_RPATH entries of a program, one a line.
rpaths() {
    otool -l "$1" | awk '
        $1 == "cmd" { wanted = ($2 == "LC_RPATH") }
        wanted && $1 == "path" {
            sub(/^ *path /, "")
            sub(/ \(offset [0-9]+\)$/, "")
            print
        }'
}

# The libraries a program needs, one a line.
libraries() {
    otool -L "$1" | awk '/^\t/ { sub(/^\t/, ""); sub(/ \(compatibility version .*$/, ""); print }'
}

# Whether the system has a library at this path. Most of its libraries are
# not files of their own: they are in its shared cache, which dyld_info
# reads the way the loader does.
system_has() {
    local found
    [ -f "$1" ] && return 0
    found="$(dyld_info -platform "$1" 2> /dev/null || true)"
    grep -q -- "-platform:" <<< "$found"
}

keep_system_rpath_only() {
    local program="$1" listed foreign library
    # One entry a round. A path can be listed more than once.
    while true; do
        listed="$(rpaths "$program")"
        foreign="$(grep -vxF "$system_libraries" <<< "$listed" | sed -n 1p || true)"
        [ -n "$foreign" ] || break
        install_name_tool -delete_rpath "$foreign" "$program"
    done

    while IFS= read -r library; do
        case "$library" in
            /System/Library/* | /usr/lib/*)
                ;;
            @rpath/*)
                if ! grep -qxF "$system_libraries" <<< "$listed" ||
                    ! system_has "$system_libraries/${library#@rpath/}"; then
                    echo "build-cli: $program needs $library, and $system_libraries on this Mac does not have it." >&2
                    echo "build-cli: it would not start. Nothing was built." >&2
                    rm -rf "$out"
                    exit 1
                fi
                ;;
            *)
                echo "build-cli: $program needs $library, which is not a library of the system." >&2
                echo "build-cli: nothing was built." >&2
                rm -rf "$out"
                exit 1
                ;;
        esac
    done < <(libraries "$program")
}

# A signature for others carries a timestamp, which notarization asks for.
# An ad hoc one has nothing to stamp.
if [ "$identity" = "-" ]; then
    timestamp="--timestamp=none"
else
    timestamp="--timestamp"
fi

# The build signs what it links. That signature goes with the change, and
# both programs are signed again.
for program in "$out/$cli" "$out/$daemon"; do
    codesign --remove-signature "$program"
    keep_system_rpath_only "$program"
    codesign --force --options runtime "$timestamp" --sign "$identity" "$program"
    codesign --verify --strict "$program"
done

if [ "$identity" = "-" ]; then
    echo "Signed ad hoc: for this Mac only. Set SIGN_IDENTITY to sign for others."
fi
echo "Built $out/$cli and $out/$daemon"
echo "To run the daemon in the background: $out/$cli service install"
