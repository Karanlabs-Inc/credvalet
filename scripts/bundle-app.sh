#!/bin/bash
#
# Builds the app bundle from the Swift package.
#
#   scripts/bundle-app.sh
#   SIGN_IDENTITY="Developer ID Application: Example (TEAMID)" scripts/bundle-app.sh
#   ARCHS="arm64 x86_64" scripts/bundle-app.sh
#
# The result is build/<Name>.app. Nothing is installed anywhere else.
#
# The bundle holds the app, which runs the daemon and shows the windows, and
# the command line tool at Contents/Helpers, which is where the app's
# Settings page says it is.
#
# Both are signed with the hardened runtime, so that another program running
# as you cannot attach a debugger to the daemon and read the master key out
# of its memory. Without SIGN_IDENTITY the signature is ad hoc: good for
# this Mac only, and new with every build, so the Keychain will ask for your
# login password again after each rebuild. See SECURITY.md.

set -euo pipefail

cd "$(dirname "$0")/.."

configuration="${CONFIGURATION:-release}"
identity="${SIGN_IDENTITY:--}"

# The names come from the one file that holds them.
brand() {
    sed -n "s/^ *public static let $1 = \"\\(.*\\)\"$/\\1/p" Sources/CredValetCore/Brand.swift
}
name="$(brand displayName)"
cli="$(brand cli)"
identifier="$(brand bundleIdentifier)"
version="$(brand version)"
for value in "$name" "$cli" "$identifier" "$version"; do
    case "$value" in
        "" | */* | .*)
            echo "bundle-app: could not read the names from Sources/CredValetCore/Brand.swift" >&2
            exit 1
            ;;
    esac
done

# ARCHS="arm64 x86_64" builds each program for both kinds of Mac, which is
# what a release is. Without it they are built for this Mac only.
architectures=""
for architecture in ${ARCHS:-}; do
    case "$architecture" in
        arm64 | x86_64)
            architectures="$architectures --arch $architecture"
            ;;
        *)
            echo "bundle-app: ARCHS can hold arm64 and x86_64, not $architecture" >&2
            exit 1
            ;;
    esac
done

# $architectures is a list of words on purpose, and is not quoted.
echo "Building $name $version ($configuration${ARCHS:+, $ARCHS})"
swift build -c "$configuration" $architectures --product CredValetApp
swift build -c "$configuration" $architectures --product "$cli"
bin="$(swift build -c "$configuration" $architectures --show-bin-path)"

app="build/$name.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources"
cp "$bin/CredValetApp" "$app/Contents/MacOS/$name"
cp "$bin/$cli" "$app/Contents/Helpers/$cli"

# Where the two programs look for libraries.
#
# A library named @rpath/... is looked for in the directories the program
# lists in its LC_RPATH entries. The build leaves three: /usr/lib/swift,
# the directory the program itself is in, and a directory inside the Xcode
# of the Mac that built it. Only the first belongs to the system. On many
# Macs the Xcode one can be written to by the person's own programs, and a
# library put there would be loaded into the program that holds the master
# key. So every entry but the system's is taken out, and the bundle is not
# made if a library would then not be found.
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
                    echo "bundle-app: $program needs $library, and $system_libraries on this Mac does not have it." >&2
                    echo "bundle-app: the app would not start. No bundle was made." >&2
                    rm -rf "$app"
                    exit 1
                fi
                ;;
            *)
                echo "bundle-app: $program needs $library, which is not a library of the system." >&2
                echo "bundle-app: no bundle was made." >&2
                rm -rf "$app"
                exit 1
                ;;
        esac
    done < <(libraries "$program")
}

# The build signs what it links. That signature goes with the change, and
# both programs are signed again below.
for program in "$app/Contents/MacOS/$name" "$app/Contents/Helpers/$cli"; do
    codesign --remove-signature "$program"
    keep_system_rpath_only "$program"
done

# The licenses and changelog go where the app goes: its own, and the
# licenses of the icons and logos that are drawn into it.
cp LICENSE NOTICE CHANGELOG.md "$app/Contents/Resources/"
cp scripts/icons/iconoir/LICENSE "$app/Contents/Resources/Iconoir-LICENSE.txt"
cp scripts/icons/services/simple-icons/LICENSE.md "$app/Contents/Resources/SimpleIcons-LICENSE.md"
cp scripts/icons/services/lobe-icons/LICENSE "$app/Contents/Resources/LobeIcons-LICENSE.txt"
cp assets/AppIcon.icns "$app/Contents/Resources/AppIcon.icns"

# LSMultipleInstancesProhibited: the system starts one copy of the app and
# no second one beside it. One vault has one daemon, and a second copy
# asked for with arguments of somebody's choosing (open -n -a ... --args)
# has no business running.
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>$name</string>
    <key>CFBundleExecutable</key>
    <string>$name</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>$identifier</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>$name</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>$version</string>
    <key>CFBundleVersion</key>
    <string>$version</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.developer-tools</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSMultipleInstancesProhibited</key>
    <true/>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST
plutil -lint "$app/Contents/Info.plist" > /dev/null

# A signature for others carries a timestamp, which notarization asks for.
# An ad hoc one has nothing to stamp.
if [ "$identity" = "-" ]; then
    timestamp="--timestamp=none"
else
    timestamp="--timestamp"
fi

# Inside out: the tool first, then the bundle that contains it.
codesign --force --options runtime "$timestamp" --sign "$identity" "$app/Contents/Helpers/$cli"
codesign --force --options runtime "$timestamp" --sign "$identity" "$app"
codesign --verify --strict --deep "$app"

if [ "$identity" = "-" ]; then
    echo "Signed ad hoc: for this Mac only. Set SIGN_IDENTITY to sign for others."
fi
echo "Built $app"
