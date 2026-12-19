#!/bin/bash
#
# Builds the app bundle from the Swift package.
#
#   scripts/bundle-app.sh
#   SIGN_IDENTITY="Developer ID Application: Example (TEAMID)" scripts/bundle-app.sh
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

echo "Building $name $version ($configuration)"
swift build -c "$configuration" --product CredValetApp
swift build -c "$configuration" --product "$cli"
bin="$(swift build -c "$configuration" --show-bin-path)"

app="build/$name.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources"
cp "$bin/CredValetApp" "$app/Contents/MacOS/$name"
cp "$bin/$cli" "$app/Contents/Helpers/$cli"
# The licenses go where the app goes: its own, and the one of the icons
# that are drawn into it.
cp LICENSE NOTICE "$app/Contents/Resources/"
cp scripts/icons/iconoir/LICENSE "$app/Contents/Resources/Iconoir-LICENSE.txt"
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
