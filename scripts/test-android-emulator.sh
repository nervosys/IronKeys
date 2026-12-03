#!/usr/bin/env bash
# Run the Android provider's device test on a running emulator or device.
#
# Builds crates/ironkeys-android/device-test as a shared library, compiles its
# Java loader to a dex with the SDK's d8, pushes both, and runs them under
# app_process, which gives the test a Java VM without an APK. The output is
# the evidence: one PASS, FAIL or SKIP line per check.
#
# Needs: ANDROID_SDK_ROOT (or ANDROID_HOME, or %LOCALAPPDATA%/Android/Sdk), an
# NDK under it, build-tools, a JDK's javac, and the Rust target for the
# device's ABI (default x86_64-linux-android). Choose the device with
# ANDROID_SERIAL when more than one is attached. This script never starts an
# emulator.
#
# IRONKEYS_TEST_ANDROID_AUTH=1 also runs the user-authentication phases: it
# sets the device PIN to 1234 (a secure lock screen is needed to create
# authentication-bound keys), creates keys under AccessPolicy::user_presence(),
# which asks on every use, checks their KeyInfo (validity -1), checks that no
# use without a prompt over that very operation succeeds, locks and unlocks
# the device with the PIN, checks that the unlock authorized nothing, and
# clears the PIN. The success path needs a real BiometricPrompt over the
# operation's CryptoObject, which app_process cannot show, so it is not run
# here. Use it only on a test emulator. On a user build (seen on Android 16)
# the key creation fails under app_process, which runs as the shell user and
# cannot reach the Gatekeeper service ("Gatekeeper service not available");
# these phases then need the test packaged as an installed app.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-${LOCALAPPDATA:-}/Android/Sdk}}"
target="${IRONKEYS_ANDROID_TARGET:-x86_64-linux-android}"
api="${IRONKEYS_ANDROID_API:-30}"
adb="$sdk/platform-tools/adb"
[ -x "$adb" ] || adb="$adb.exe"
ndk="$(ls -d "$sdk"/ndk/* | sort -V | tail -1)"
host="$(ls "$ndk/toolchains/llvm/prebuilt" | head -1)"
clang_target="${target/armv7-linux-androideabi/armv7a-linux-androideabi}"
linker="$ndk/toolchains/llvm/prebuilt/$host/bin/${clang_target}${api}-clang"
# On Windows the NDK ships both an extensionless shell script, which Windows
# cannot execute, and a .cmd wrapper: prefer the wrapper when it exists.
[ -e "$linker.cmd" ] && linker="$linker.cmd"
build_tools="$(ls -d "$sdk"/build-tools/* | sort -V | tail -1)"
d8="$build_tools/d8"
[ -e "$d8.bat" ] && d8="$d8.bat"
upper="$(echo "$target" | tr 'a-z-' 'A-Z_')"
export "CARGO_TARGET_${upper}_LINKER=$linker"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cd "$root/crates/ironkeys-android/device-test"
cargo build --target "$target"
lib="${CARGO_TARGET_DIR:-target}/$target/debug/libironkeys_device_test.so"
javac --release 11 -d "$work/classes" java/IkDeviceTest.java
if [[ "$d8" == *.bat ]]; then
    (cd "$work" && cmd //c "$(cygpath -w "$d8") --release --min-api 30 --output $(cygpath -w "$work") $(cygpath -w "$work/classes/IkDeviceTest.class")")
else
    "$d8" --release --min-api 30 --output "$work" "$work/classes/IkDeviceTest.class"
fi

# Git Bash rewrites arguments that look like POSIX paths, which would turn
# the device paths below into Windows ones: pass adb's arguments through
# untouched, and give it local files as native paths.
adb_() { MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' "$adb" "$@"; }
native() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }

dir=/data/local/tmp/ironkeys
adb_ shell mkdir -p "$dir"
adb_ push "$(native "$lib")" "$dir/libironkeys_device_test.so" >/dev/null
adb_ push "$(native "$work/classes.dex")" "$dir/classes.dex" >/dev/null

run() {
    adb_ shell "CLASSPATH=$dir/classes.dex app_process / IkDeviceTest $dir/libironkeys_device_test.so $1"
}

echo "device: $(adb_ shell getprop ro.product.model) / Android $(adb_ shell getprop ro.build.version.release) / SDK $(adb_ shell getprop ro.build.version.sdk) / $(adb_ shell getprop ro.build.fingerprint)"
status=0
run all || status=1

if [ "${IRONKEYS_TEST_ANDROID_AUTH:-0}" = 1 ]; then
    adb_ shell locksettings set-pin 1234 >/dev/null
    run auth-create || status=1
    # Lock, wake and unlock with the PIN: the unlock is a device-credential
    # authentication, which a per-use key must not accept.
    adb_ shell input keyevent KEYCODE_SLEEP
    sleep 2
    adb_ shell input keyevent KEYCODE_WAKEUP
    sleep 1
    adb_ shell input keyevent KEYCODE_MENU
    sleep 1
    adb_ shell input text 1234
    adb_ shell input keyevent KEYCODE_ENTER
    sleep 2
    run auth-use || status=1
    run auth-cleanup || status=1
    adb_ shell locksettings clear --old 1234 >/dev/null
fi

adb_ shell rm -rf "$dir"
exit $status
