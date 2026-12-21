#!/bin/bash
#
# Makes the files of a release.
#
#   SIGN_IDENTITY="Developer ID Application: Example (TEAMID)" scripts/release.sh
#   SIGN_IDENTITY="..." NOTARY_PROFILE=<name> scripts/release.sh
#   SIGN_IDENTITY="..." NOTARY_PROFILE=<name> scripts/release.sh --upload
#   scripts/release.sh --adhoc
#
# The result is in dist/, and these are the files install.sh asks for:
#
#   <Name>.app.zip      the app, with the command line tool inside it
#   <tool>-cli.tar.gz   the command line tool and the daemon, for a setup
#                       without the app
#   SHA256SUMS          what the two must hash to
#
# Each program is built for Apple silicon and for Intel, by
# scripts/bundle-app.sh and scripts/build-cli.sh, which say how they are
# prepared and why. Set ARCHS to build for less.
#
# A release is signed with a Developer ID, the one whose team install.sh
# names: it installs nothing that is signed by anybody else.
# `security find-identity -v -p codesigning` lists the identities on this
# Mac. --adhoc signs without one, to try this script. What that makes is
# not a release.
#
# With NOTARY_PROFILE the files are sent to Apple to be notarized, and the
# app carries Apple's answer with it afterwards. The profile is made once:
#
#   xcrun notarytool store-credentials <name> --apple-id <you> --team-id <TEAMID>
#
# Before it ends, the script has install.sh install what it made into a
# folder it throws away. If that works, the files are what the installer
# takes.
#
# Without --upload nothing leaves this Mac but what goes to Apple for
# notarizing. With it, the files become a draft release on GitHub, named
# for the version in Sources/CredValetCore/Brand.swift. A draft is seen by
# nobody until it is published there. That needs gh, a checkout with
# nothing uncommitted, a commit that is already on GitHub, and
# notarization.

set -euo pipefail

cd "$(dirname "$0")/.."

fail() {
    echo "release: $*" >&2
    exit 1
}

upload="no"
adhoc="no"
for argument in "$@"; do
    case "$argument" in
        --upload) upload="yes" ;;
        --adhoc) adhoc="yes" ;;
        -h | --help)
            sed -n '2,/^$/{ s/^# \{0,1\}//; p; }' "$0"
            exit 0
            ;;
        *) fail "there is no option $argument" ;;
    esac
done

identity="${SIGN_IDENTITY:-}"
profile="${NOTARY_PROFILE:-}"
archs="${ARCHS:-arm64 x86_64}"

# The names come from the one file that holds them.
brand() {
    sed -n "s/^ *public static let $1 = \"\\(.*\\)\"$/\\1/p" Sources/CredValetCore/Brand.swift
}
name="$(brand displayName)"
cli="$(brand cli)"
version="$(brand version)"
for value in "$name" "$cli" "$version"; do
    case "$value" in
        "" | */* | .*) fail "could not read the names from Sources/CredValetCore/Brand.swift" ;;
    esac
done
daemon="${cli}d"

# The installer cannot read that file: it is run from a download, on its
# own. It carries the names itself, and they have to be the same.
installer() {
    sed -n "s/^$1=\"\\(.*\\)\"$/\\1/p" install.sh
}
[ "$(installer name)" = "$name" ] && [ "$(installer cli)" = "$cli" ] ||
    fail "install.sh names $(installer name) and $(installer cli). Brand.swift names $name and $cli."
team="$(installer team)"
repository="$(installer repository)"
[ -n "$team" ] && [ -n "$repository" ] || fail "could not read the team and the repository from install.sh"
# The programs update themselves from the same place, and take only what
# the same team signed. A release whose two halves disagree would install
# and then refuse every update, or look for them where there are none.
[ "$team" = "$(brand releaseTeam)" ] && [ "$repository" = "$(brand repository)" ] ||
    fail "install.sh names team $team and $repository. Brand.swift names $(brand releaseTeam) and $(brand repository)."

if [ "$adhoc" = "yes" ]; then
    [ -z "$identity" ] || fail "--adhoc signs without an identity. Leave SIGN_IDENTITY out, or leave --adhoc out."
    identity="-"
elif [ -z "$identity" ]; then
    fail "set SIGN_IDENTITY to the Developer ID Application identity of team $team (security find-identity -v -p codesigning lists what this Mac has), or pass --adhoc to try the script without one."
fi

# Extracts the body of `## [<version>]` from CHANGELOG.md, stopping at the
# next release heading or reference link block.
changelog_section() {
    [ -f CHANGELOG.md ] || return 0
    awk -v ver="$1" '
        $0 ~ "^## \\[" ver "\\]" { in_section = 1; next }
        in_section && /^## \[/ { exit }
        in_section && /^\[[^]]+\]: / { exit }
        in_section { print }
    ' CHANGELOG.md
}

if [ "$upload" = "yes" ]; then
    [ "$identity" != "-" ] || fail "--upload is for a release, and a release is signed with a Developer ID."
    [ -n "$profile" ] || fail "--upload is for a release, and a release is notarized: set NOTARY_PROFILE."
    command -v gh > /dev/null || fail "--upload needs gh."
    [ -z "$(git status --porcelain)" ] ||
        fail "the checkout has changes that are not committed. A release is made from a commit."
    commit="$(git rev-parse HEAD)"
    [ -n "$(git branch --remotes --contains "$commit")" ] ||
        fail "commit $commit is not on GitHub yet. Push it first."
    [ -z "$(git tag --list "v$version")" ] ||
        fail "there is a tag v$version already. Raise the version in Sources/CredValetCore/Brand.swift."
    [ -n "$(changelog_section "$version")" ] ||
        fail "CHANGELOG.md has no section for $version. Add ## [$version] before releasing."
fi

echo "Making $name $version for $archs"
SIGN_IDENTITY="$identity" ARCHS="$archs" CONFIGURATION=release scripts/bundle-app.sh
SIGN_IDENTITY="$identity" ARCHS="$archs" CONFIGURATION=release scripts/build-cli.sh

app="build/$name.app"
programs="build/cli"

# What install.sh asks of a program of a release. Better found out here
# than by the people who install it.
if [ "$identity" != "-" ]; then
    requirement="anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$team\""
    for item in "$app" "$app/Contents/Helpers/$cli" "$programs/$cli" "$programs/$daemon"; do
        codesign --verify --strict "-R=$requirement" "$item" ||
            fail "$item is not signed with a Developer ID of team $team, which is the one install.sh takes."
    done
fi
for item in "$app/Contents/MacOS/$name" "$app/Contents/Helpers/$cli" "$programs/$cli" "$programs/$daemon"; do
    for arch in $archs; do
        lipo "$item" -verify_arch "$arch" || fail "$item is not built for $arch."
    done
done

work="$(mktemp -d "${TMPDIR:-/tmp}/$cli-release.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT

# Sends the archive $1 to Apple and waits for the answer.
notarize() {
    local answer
    echo "Notarizing $(basename "$1")"
    answer="$(xcrun notarytool submit "$1" --keychain-profile "$profile" --wait 2>&1)" || {
        echo "$answer" >&2
        fail "Apple's notary service could not be asked about $(basename "$1")."
    }
    grep -E '^ *(id|status): ' <<< "$answer" | sort -u || true
    grep -q "status: Accepted" <<< "$answer" || {
        echo "$answer" >&2
        fail "Apple did not accept $(basename "$1"). \`xcrun notarytool log <id> --keychain-profile $profile\` says why."
    }
}

if [ -n "$profile" ]; then
    [ "$identity" != "-" ] || fail "Apple notarizes what is signed with a Developer ID, not what is signed ad hoc."
    ditto -c -k --keepParent "$app" "$work/app-for-apple.zip"
    notarize "$work/app-for-apple.zip"
    # The app carries the answer with it. A bare program has nowhere to
    # keep one: macOS asks Apple about it the first time it runs.
    xcrun stapler staple "$app"
    xcrun stapler validate "$app"
    ditto -c -k "$programs" "$work/programs-for-apple.zip"
    notarize "$work/programs-for-apple.zip"
fi

out="dist"
rm -rf "$out"
mkdir -p "$out"

app_archive="$name.app.zip"
cli_archive="$cli-cli.tar.gz"

ditto -c -k --keepParent "$app" "$out/$app_archive"

folder="$work/$cli-cli"
mkdir "$folder"
cp "$programs/$cli" "$programs/$daemon" LICENSE NOTICE CHANGELOG.md "$folder/"
# Without this, tar adds a second file beside each file that has extended
# attributes.
COPYFILE_DISABLE=1 tar -czf "$out/$cli_archive" -C "$work" "$cli-cli"

(cd "$out" && shasum -a 256 "$app_archive" "$cli_archive" > SHA256SUMS)

# The installer has to take what was just made. It is pointed at a vault
# that does not exist, so that nothing it does is about yours.
echo "Trying the installer on $out"
for kind in "" "--app"; do
    # shellcheck disable=SC2086
    env "$(brand environmentPrefix)_HOME=$work/no-vault" ./install.sh $kind --from "$out" \
        --prefix "$work/try" --applications "$work/try/Applications" \
        --no-service --no-open > "$work/install.log" 2>&1 || {
        cat "$work/install.log" >&2
        fail "install.sh ${kind:-(the command line tool)} does not take the files in $out."
    }
    rm -rf "$work/try"
done

echo
echo "Made $name $version in $out:"
(cd "$out" && ls -l "$app_archive" "$cli_archive" SHA256SUMS | awk '{ printf "  %10d  %s\n", $5, $9 }')
if [ "$identity" = "-" ]; then
    echo "Signed ad hoc: this is not a release. install.sh takes it from a folder only (--from $out)."
elif [ -z "$profile" ]; then
    echo "Signed, and not notarized: set NOTARY_PROFILE for a release."
fi

if [ "$upload" = "yes" ]; then
    notes="$work/release-notes.md"
    changelog_section "$version" > "$notes"
    printf '\nFull changelog: https://karanlabs.com/credvalet/changelog/ · [CHANGELOG.md](https://github.com/%s/blob/v%s/CHANGELOG.md)\n' \
        "$repository" "$version" >> "$notes"
    gh release create "v$version" "$out/$app_archive" "$out/$cli_archive" "$out/SHA256SUMS" \
        --repo "$repository" --target "$commit" --title "$name $version" --draft --notes-file "$notes"
    echo "This is a draft. Look at it on GitHub and publish it there:"
    echo "  gh release edit v$version --repo $repository --draft=false"
fi
