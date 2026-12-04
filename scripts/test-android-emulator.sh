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
# which asks on every use, checks their KeyInfo (no validity window), checks that no
# use without a prompt over that very operation succeeds, locks and unlocks
# the device with the PIN, checks that the unlock authorized nothing, and
# clears the PIN. Use it only on a test emulator. These phases run in an
# installed app (device-test/app), not under app_process: creating an
# authentication-bound key needs the Gatekeeper service, which the shell user
# cannot reach on a user build ("Gatekeeper service not available"). The
# script builds the APK with the SDK's aapt2, d8, zipalign and apksigner,
# signs it with ~/.android/debug.keystore (or a throwaway key it makes with
# the JDK's keytool), runs the no-authentication checks in it as well, and
# uninstalls it at the end. Python 3 packs the APK.
#
# IRONKEYS_ANDROID_TARGET picks the Rust target. A library for another ABI
# than the device's (aarch64-linux-android on an x86_64 emulator) cannot run
# under app_process, so the script runs the no-authentication checks in the
# app instead, where an image with ARM translation (libndk_translation)
# runs it translated. The success path needs a
# person to answer a BiometricPrompt over the operation's CryptoObject, so it
# is not run here.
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
auth="${IRONKEYS_TEST_ANDROID_AUTH:-0}"

cd "$root/crates/ironkeys-android/device-test"
cargo build --target "$target"
# Ask cargo where it builds: a target-dir in a cargo config moves it.
target_dir="$(cargo metadata --format-version 1 --no-deps |
    sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p' | sed 's/\\\\/\//g')"
lib="$target_dir/$target/debug/libironkeys_device_test.so"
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
    adb_ shell "IRONKEYS_DT_STATE=$dir CLASSPATH=$dir/classes.dex app_process / IkDeviceTest $dir/libironkeys_device_test.so $1"
}

case "$target" in
    x86_64-*) abi=x86_64 ;;
    aarch64-*) abi=arm64-v8a ;;
    armv7-*) abi=armeabi-v7a ;;
    i686-*) abi=x86 ;;
    *) echo "no ABI for $target" >&2; exit 2 ;;
esac
device_abi="$(adb_ shell getprop ro.product.cpu.abi | tr -d '\r')"
echo "device: $(adb_ shell getprop ro.product.model) / Android $(adb_ shell getprop ro.build.version.release) / SDK $(adb_ shell getprop ro.build.version.sdk) / $(adb_ shell getprop ro.build.fingerprint)"
echo "library: $abi, device: $device_abi"
status=0
use_app="$auth"
if [ "$abi" = "$device_abi" ]; then
    run all || status=1
else
    # app_process is the device's own ABI and cannot load this library. An
    # app can, if the image translates it (x86_64 emulator images run arm64
    # apps through libndk_translation): run the checks there instead.
    echo "SKIP app_process: it cannot load the $abi library on this $device_abi device; running the checks in the app"
    use_app=1
fi

if [ "$use_app" = 1 ]; then
    pkg=ai.nervosys.ironkeys.devicetest
    app="$root/crates/ironkeys-android/device-test/app"
    platform="$(ls -d "$sdk"/platforms/android-* | sort -V | tail -1)/android.jar"
    tool() { if [ -e "$build_tools/$1.exe" ]; then echo "$build_tools/$1.exe"; elif [ -e "$build_tools/$1.bat" ]; then echo "$build_tools/$1.bat"; else echo "$build_tools/$1"; fi; }
    # The first Python that runs: on Windows "python3" may be the Store stub.
    py=""
    for c in python3 python; do
        if command -v "$c" >/dev/null && "$c" -c 'import zipfile' 2>/dev/null; then py="$c"; break; fi
    done
    [ -n "$py" ] || { echo "the app build needs Python 3" >&2; exit 2; }

    # Build: the manifest, the runner and the loader class into a dex, the
    # library under lib/<abi>/, aligned and signed.
    "$(tool aapt2)" link -o "$(native "$work/base.apk")" --manifest "$(native "$app/AndroidManifest.xml")" \
        -I "$(native "$platform")" --min-sdk-version 30 --target-sdk-version 36 --debug-mode
    mkdir -p "$work/app-classes" "$work/app-dex"
    javac --release 11 -cp "$(native "$platform")" -d "$work/app-classes" \
        "$app/java/ai/nervosys/ironkeys/devicetest/Runner.java" java/IkDeviceTest.java
    classes=()
    while IFS= read -r c; do classes+=("$(native "$c")"); done < <(find "$work/app-classes" -name '*.class')
    if [[ "$d8" == *.bat ]]; then
        cmd //c "$(native "$d8")" --release --min-api 30 --lib "$(native "$platform")" --output "$(native "$work/app-dex")" "${classes[@]}"
    else
        "$d8" --release --min-api 30 --lib "$platform" --output "$work/app-dex" "${classes[@]}"
    fi
    "$py" -I -c 'import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "a", zipfile.ZIP_DEFLATED) as z:
    z.write(sys.argv[2], "classes.dex")
    z.write(sys.argv[3], "lib/" + sys.argv[4] + "/libironkeys_device_test.so")' \
        "$(native "$work/base.apk")" "$(native "$work/app-dex/classes.dex")" "$(native "$lib")" "$abi"
    "$(tool zipalign)" -f -p 4 "$(native "$work/base.apk")" "$(native "$work/aligned.apk")"
    keystore="$HOME/.android/debug.keystore"
    if [ ! -e "$keystore" ]; then
        java_home="$(java -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java.home = //p')"
        keystore="$work/test.keystore"
        "$java_home/bin/keytool" -genkeypair -keystore "$(native "$keystore")" -storepass android \
            -keypass android -alias androiddebugkey -keyalg EC -groupname secp256r1 \
            -dname "CN=IronKeys device test" -validity 1 >/dev/null 2>&1
    fi
    apk="$work/ironkeys-device-test.apk"
    if [[ "$(tool apksigner)" == *.bat ]]; then
        cmd //c "$(native "$(tool apksigner)")" sign --ks "$(native "$keystore")" --ks-pass pass:android \
            --key-pass pass:android --ks-key-alias androiddebugkey --out "$(native "$apk")" "$(native "$work/aligned.apk")"
    else
        "$(tool apksigner)" sign --ks "$keystore" --ks-pass pass:android --key-pass pass:android \
            --ks-key-alias androiddebugkey --out "$apk" "$work/aligned.apk"
    fi

    adb_ uninstall "$pkg" >/dev/null 2>&1 || true
    adb_ install -t "$(native "$apk")" >/dev/null

    # Each phase in a fresh process: stop the app, start the runner, wait for
    # its .done file, print its log, and pass if it counted no failure.
    app_run() {
        adb_ shell am force-stop "$pkg"
        adb_ shell am start -W -n "$pkg/.Runner" --es phase "$1" >/dev/null
        local done="" i
        for i in $(seq 1 240); do
            done="$(adb_ shell run-as "$pkg" cat "files/$1.done" 2>/dev/null | tr -d '\r')" || done=""
            [ -n "$done" ] && break
            sleep 0.5
        done
        # stderr is in the log too, for a panic; drop the emulator's GL
        # renderer chatter that comes with it.
        adb_ shell run-as "$pkg" cat "files/$1.log" 2>/dev/null | tr -d '\r' | grep -v '^s_gl' || true
        if [ "$done" != 0 ]; then
            [ -n "$done" ] || echo "FAIL app phase $1: no result after 120 s"
            return 1
        fi
    }

    echo "app: $pkg (installed, debuggable, test signing key)"
    app_run all || status=1
fi

if [ "$auth" = 1 ]; then
    adb_ shell locksettings set-pin 1234 >/dev/null
    app_run auth-create || status=1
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
    app_run auth-use || status=1
    app_run auth-cleanup || status=1
    adb_ shell locksettings clear --old 1234 >/dev/null
fi
if [ "$use_app" = 1 ]; then adb_ uninstall "$pkg" >/dev/null; fi

adb_ shell rm -rf "$dir"
exit $status
