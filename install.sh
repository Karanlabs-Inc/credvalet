#!/bin/bash
#
# Installs credvalet on this Mac.
#
#   curl -fsSL https://raw.githubusercontent.com/Karanlabs-Inc/credvalet/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/Karanlabs-Inc/credvalet/main/install.sh | bash -s -- --app
#
# Without options it installs the command line tool and the daemon, and has
# macOS start the daemon at login: a setup without the app. With --app it
# installs the menu bar app, which runs the daemon itself, and links the
# command line tool that is inside it. One or the other: one vault has one
# daemon.
#
# What it installs is a release of this project. Before anything is put in
# place the files are compared with the release's list of checksums, and
# each program with the Developer ID that releases are signed with. A
# program signed by anybody else is not installed.
#
# In a checkout, `./install.sh --build` builds the programs there instead,
# which needs Xcode, and installs those.
#
# It never touches a vault or its key. `--uninstall` takes out what was
# installed and leaves both.
#
# Everything is in functions and the last line starts them, so that a
# download that stops half way runs nothing.

set -euo pipefail

# The names. scripts/release.sh compares them with
# Sources/CredValetCore/Brand.swift before it makes a release.
name="CredValet"
cli="credvalet"
repository="Karanlabs-Inc/credvalet"
# The team of the Developer ID that releases are signed with.
team="38RD97FWR3"

daemon="${cli}d"
app_archive="$name.app.zip"
cli_archive="$cli-cli.tar.gz"
sums="SHA256SUMS"

# What a program of a release has to satisfy: signed with a Developer ID
# that Apple issued, to this team.
release_requirement="anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$team\""

say() {
    echo "$*"
}

fail() {
    echo "install: $*" >&2
    exit 1
}

usage() {
    cat <<USAGE
Installs $name on this Mac.

  install.sh              the command line tool and the daemon, started by
                          macOS at login. No app.
  install.sh --app        the menu bar app, with the command line tool
                          that is inside it.
  install.sh --uninstall  take out what was installed. The vault and its
                          key stay.

Options:
  --version <x.y.z>       that release, not the latest one
  --prefix <folder>       the programs go in <folder>/bin (/usr/local)
  --applications <folder> the app goes in <folder> (/Applications)
  --no-service            do not set up the daemon in the background
  --no-open               do not open the app after installing it
  --build                 in a checkout: build here, download nothing
  --from <folder or URL>  take the release's files from there, not from
                          GitHub. A folder is what scripts/release.sh
                          leaves in dist/.
  --insecure-file-key     for trying it out: the background daemon keeps
                          the vault's key in a file, not in the Keychain

A folder that only an administrator may write in, such as /usr/local/bin,
is written with sudo, which asks for your password.
USAGE
}

# The folder this script is in, or nothing when it came through a pipe.
script_folder() {
    local script="${BASH_SOURCE[0]:-}"
    [ -n "$script" ] && [ -f "$script" ] || return 0
    (cd "$(dirname "$script")" && pwd)
}

# Runs a command that writes in the folder $1: as you where you may write
# there, with sudo where only an administrator may.
in_folder() {
    local folder="$1" there="$1"
    shift
    while [ ! -e "$there" ]; do
        there="$(dirname "$there")"
    done
    if [ -w "$there" ]; then
        "$@"
        return
    fi
    if [ "$told_about_sudo" = "no" ]; then
        say "Writing in $folder takes an administrator: sudo asks for your password."
        told_about_sudo="yes"
    fi
    sudo "$@"
}

# The ids of the processes that run the app at $1.
running() {
    ps -axww -o pid=,comm= | awk -v program="$1/Contents/MacOS/$name" '
        {
            id = $1
            sub(/^ *[0-9]+ /, "")
            if ($0 == program) print id
        }'
}

# Puts the file $1 of the release at $2.
fetch() {
    local file="$1" to="$2" protocols="=https"
    if [ "$origin" = "folder" ]; then
        [ -f "$from/$file" ] || fail "$from has no $file."
        cp "$from/$file" "$to"
        return
    fi
    # Plain http only to this Mac itself, which is how a release is tried
    # before it is published.
    case "$from" in
        http://127.0.0.1:* | http://localhost:*)
            protocols="=http,https"
            ;;
    esac
    curl --fail --location --silent --show-error \
        --proto "$protocols" --proto-redir "$protocols" \
        --output "$to" "$from/$file" ||
        fail "could not download $from/$file"
}

# Stops unless the file at $2 is the one the release lists as $1.
check_sum() {
    local file="$1" at="$2" listed found
    listed="$(awk -v file="$file" '$2 == file || $2 == "*" file { print $1 }' "$work/$sums")"
    found="$(shasum -a 256 "$at" | awk '{ print $1 }')"
    [ -n "$listed" ] || fail "the release's $sums does not list $file."
    [ "$listed" = "$found" ] ||
        fail "$file is not the file the release lists (SHA-256 $found, listed is $listed). Nothing was installed."
}

# Stops unless the program or the app at $1, called $2 when it is spoken
# of, is signed as one of a release is: with the Developer ID of this
# project, and with the hardened runtime, without which another program
# running as you can read the daemon's memory. One built on this Mac, or
# taken from a folder on it, may be signed ad hoc instead.
check_signature() {
    local item="$1" called="$2" described
    codesign --verify --strict --deep "$item" 2> /dev/null ||
        fail "$called has no valid code signature. Nothing was installed."
    described="$(codesign --display --verbose=2 "$item" 2>&1)"
    if grep -q '^Signature=adhoc$' <<< "$described"; then
        [ "$origin" != "download" ] ||
            fail "$called is signed ad hoc, not with the Developer ID of this project. Nothing was installed."
        signed_ad_hoc="yes"
    else
        codesign --verify --strict "-R=$release_requirement" "$item" 2> /dev/null ||
            fail "$called is not signed with the Developer ID of this project (team $team). Nothing was installed."
    fi
    grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([a-z,-]*runtime[a-z,-]*\)' <<< "$described" ||
        fail "$called is not built with the hardened runtime. Nothing was installed."
}

# Takes out the daemon that macOS starts at login, if there is one, with
# the tool at $1. Says so only when there was one.
remove_service() {
    local said
    said="$("$1" service remove < /dev/null)" || return 1
    case "$said" in
        Stopped*) say "$said" ;;
    esac
}

# Stops unless the tool at $1 runs on this Mac, and notes its version.
check_runs() {
    installed_version="$("$1" --version 2> /dev/null < /dev/null || true)"
    [ -n "$installed_version" ] ||
        fail "$cli does not run on this Mac ($(uname -m), macOS $(sw_vers -productVersion)). Nothing was installed."
}

# Gets the release's files for $1 (cli or app), checked against its list.
get() {
    local archive="$cli_archive"
    [ "$1" = "cli" ] || archive="$app_archive"
    if [ "$origin" = "download" ]; then
        say "Downloading $archive"
    fi
    fetch "$sums" "$work/$sums"
    fetch "$archive" "$work/$archive"
    check_sum "$archive" "$work/$archive"
    mkdir "$work/unpacked"
    if [ "$1" = "cli" ]; then
        tar -xzf "$work/$archive" -C "$work/unpacked"
        staged="$work/unpacked/$cli-cli"
    else
        ditto -x -k "$work/$archive" "$work/unpacked"
        staged="$work/unpacked/$name.app"
    fi
}

# Builds $1 (cli or app) in the checkout this script is in.
build() {
    local checkout
    checkout="$(script_folder)"
    [ -n "$checkout" ] && [ -f "$checkout/Package.swift" ] && [ -x "$checkout/scripts/build-cli.sh" ] ||
        fail "--build works in a checkout: git clone https://github.com/$repository.git, and run ./install.sh --build in it."
    command -v swift > /dev/null ||
        fail "building needs Xcode: swift was not found."
    if [ "$1" = "cli" ]; then
        "$checkout/scripts/build-cli.sh"
        staged="$checkout/build/cli"
    else
        "$checkout/scripts/bundle-app.sh"
        staged="$checkout/build/$name.app"
    fi
}

# A file that is a program of its own, and not a link to something else.
is_program() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ -x "$1" ]
}

install_programs() {
    local bin="$prefix/bin" program
    for program in "$cli" "$daemon"; do
        is_program "$staged/$program" || fail "the release has no $program in it."
        check_signature "$staged/$program" "$program"
    done
    check_runs "$staged/$cli"
    [ ! -d "$bin/$cli" ] && [ ! -d "$bin/$daemon" ] || fail "$bin/$cli or $bin/$daemon is a folder."

    in_folder "$bin" install -d -m 0755 "$bin"
    # Each goes in under another name and is then renamed. A link at the
    # old name, such as the one to the tool inside the app, is replaced and
    # not followed, and a daemon that is running keeps the file it started
    # from.
    for program in "$daemon" "$cli"; do
        in_folder "$bin" install -m 0755 "$staged/$program" "$bin/.$program.installing"
        in_folder "$bin" mv -f "$bin/.$program.installing" "$bin/$program"
        codesign --verify --strict "$bin/$program" ||
            fail "$bin/$program did not arrive whole."
    done
    say "Installed $cli $installed_version and $daemon in $bin."
}

set_up_service() {
    local bin="$prefix/bin"
    local arguments=(service install)
    [ "$file_key" = "no" ] || arguments+=(--insecure-file-key)
    say ""
    if "$bin/$cli" "${arguments[@]}" < /dev/null; then
        return
    fi
    say ""
    say "$cli and $daemon are installed, but the daemon is not set up to run in the background: see above."
    say "Once that is settled: $cli service install"
    exit 1
}

install_app() {
    local target="$applications/$name.app" bin="$prefix/bin" previous="$applications/.$name.app.previous"
    [ -d "$staged" ] && [ ! -L "$staged" ] || fail "the release has no $name.app in it."
    is_program "$staged/Contents/Helpers/$cli" || fail "the app has no $cli in it."
    check_signature "$staged" "$name.app"
    check_signature "$staged/Contents/Helpers/$cli" "$cli inside the app"
    check_runs "$staged/Contents/Helpers/$cli"
    [ ! -d "$bin/$cli" ] || fail "$bin/$cli is a folder."

    if [ -e "$target" ] && [ -n "$(running "$target")" ]; then
        fail "$name is open. Quit it from its menu bar item, then run this again."
    fi

    in_folder "$applications" install -d -m 0755 "$applications"
    in_folder "$applications" rm -rf "$previous"
    if [ -e "$target" ]; then
        in_folder "$applications" mv "$target" "$previous"
    fi
    if ! in_folder "$applications" ditto "$staged" "$target"; then
        in_folder "$applications" rm -rf "$target"
        if [ -e "$previous" ]; then
            in_folder "$applications" mv "$previous" "$target"
        fi
        fail "could not put $name.app in $applications. What was there is back in its place."
    fi
    in_folder "$applications" rm -rf "$previous"
    codesign --verify --strict --deep "$target" ||
        fail "$target did not arrive whole."
    say "Installed $name $installed_version in $applications."

    # The app runs the daemon. One that macOS starts at login, for a setup
    # without the app, would be in its way: one vault has one daemon.
    remove_service "$target/Contents/Helpers/$cli" ||
        fail "$name is installed, but the daemon in the background could not be taken out, and the app cannot run beside it. Try: $target/Contents/Helpers/$cli service remove"
    if is_program "$bin/$daemon"; then
        in_folder "$bin" rm -f "$bin/$daemon"
        say "Removed $bin/$daemon: the app runs the daemon from now on."
    fi

    in_folder "$bin" install -d -m 0755 "$bin"
    in_folder "$bin" ln -sfn "$target/Contents/Helpers/$cli" "$bin/$cli"
    say "Linked $bin/$cli to the tool inside the app."
}

uninstall() {
    local target="$applications/$name.app" bin="$prefix/bin" found="no"
    if [ -e "$target" ] && [ -n "$(running "$target")" ]; then
        fail "$name is open. Quit it from its menu bar item, then run this again."
    fi
    if [ -x "$bin/$cli" ]; then
        remove_service "$bin/$cli" ||
            fail "the daemon in the background could not be taken out. Nothing was removed."
    fi
    if [ -e "$bin/$cli" ] || [ -L "$bin/$cli" ]; then
        in_folder "$bin" rm -f "$bin/$cli"
        say "Removed $bin/$cli"
        found="yes"
    fi
    if [ -e "$bin/$daemon" ] || [ -L "$bin/$daemon" ]; then
        in_folder "$bin" rm -f "$bin/$daemon"
        say "Removed $bin/$daemon"
        found="yes"
    fi
    if [ -d "$target" ]; then
        in_folder "$applications" rm -rf "$target"
        say "Removed $target"
        found="yes"
    fi
    if [ "$found" = "no" ]; then
        say "Nothing of $name is installed in $bin or $applications."
        return
    fi
    say ""
    say "Your vault and its key are where they were, and so is what"
    say "\`$cli setup\` wrote for your coding agents."
}

path_note() {
    local bin="$prefix/bin"
    case ":$PATH:" in
        *":$bin:"*) ;;
        *)
            say ""
            say "$bin is not on your PATH. Add this line to ~/.zshrc:"
            say "  export PATH=\"$bin:\$PATH\""
            ;;
    esac
}

main() {
    local what="cli" version="" service="yes" open_app="yes" build="no" remove="no" macos temporary
    prefix="/usr/local"
    applications="/Applications"
    from=""
    file_key="no"
    told_about_sudo="no"
    signed_ad_hoc="no"
    installed_version=""
    staged=""

    while [ $# -gt 0 ]; do
        case "$1" in
            --app) what="app" ;;
            --uninstall) remove="yes" ;;
            --no-service) service="no" ;;
            --no-open) open_app="no" ;;
            --build) build="yes" ;;
            --insecure-file-key) file_key="yes" ;;
            --version | --prefix | --applications | --from)
                [ $# -ge 2 ] || fail "$1 needs a value (see --help)."
                case "$1" in
                    --version) version="${2#v}" ;;
                    --prefix) prefix="${2%/}" ;;
                    --applications) applications="${2%/}" ;;
                    --from) from="${2%/}" ;;
                esac
                shift
                ;;
            -h | --help)
                usage
                exit 0
                ;;
            *) fail "there is no option $1 (see --help)." ;;
        esac
        shift
    done

    [ "$(uname -s)" = "Darwin" ] || fail "$name is for macOS."
    macos="$(sw_vers -productVersion)"
    [ "${macos%%.*}" -ge 14 ] || fail "$name needs macOS 14 or later. This is macOS $macos."
    # Run as root it would set the daemon up for root, and leave you
    # with files you cannot change.
    [ "$(id -u)" -ne 0 ] || fail "run this as yourself, without sudo. It asks for sudo where it needs it."
    case "$prefix" in /?*) ;; *) fail "--prefix takes a full path." ;; esac
    case "$applications" in /?*) ;; *) fail "--applications takes a full path." ;; esac

    if [ "$remove" = "yes" ]; then
        uninstall
        return
    fi

    case "$version" in
        *[!0-9A-Za-z.-]*) fail "--version takes a version such as 0.1.0." ;;
    esac
    [ "$build" = "no" ] || [ -z "$from$version" ] || fail "--build takes what is in the checkout: it goes with neither --from nor --version."
    [ -z "$from" ] || [ -z "$version" ] || fail "--from names the release's files itself: it does not go with --version."
    [ "$file_key" = "no" ] || [ "$what" = "cli" ] || fail "--insecure-file-key is for the daemon in the background, not for the app."

    if [ "$build" = "yes" ]; then
        origin="build"
    elif [ -z "$from" ]; then
        origin="download"
        from="https://github.com/$repository/releases/latest/download"
        [ -z "$version" ] || from="https://github.com/$repository/releases/download/v$version"
    else
        case "$from" in
            https://* | http://127.0.0.1:* | http://localhost:*)
                origin="download"
                ;;
            *://*)
                fail "--from takes a folder or an https address."
                ;;
            *)
                [ -d "$from" ] || fail "$from is not a folder."
                origin="folder"
                from="$(cd "$from" && pwd)"
                ;;
        esac
    fi

    temporary="${TMPDIR:-/tmp}"
    work="$(mktemp -d "${temporary%/}/$cli-install.XXXXXXXX")"
    trap 'rm -rf "$work"' EXIT

    if [ "$origin" = "build" ]; then
        build "$what"
    else
        get "$what"
    fi

    if [ "$what" = "cli" ]; then
        install_programs
    else
        install_app
    fi
    if [ "$signed_ad_hoc" = "yes" ]; then
        say "It is signed for this Mac only, and anew with every build: after an update macOS asks once for your login password, for the vault's key."
    fi

    if [ "$what" = "cli" ]; then
        if [ "$service" = "yes" ]; then
            set_up_service
        else
            say "The daemon is not set up. To have macOS start it at login: $cli service install"
        fi
    elif [ "$open_app" = "yes" ]; then
        open "$applications/$name.app"
        say "Opened $name: it is in the menu bar."
    fi

    path_note
    say ""
    say "Next: \`$cli setup\` connects your coding agents, \`$cli --help\` lists the rest."
}

main "$@"
