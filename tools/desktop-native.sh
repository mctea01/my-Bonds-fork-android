#!/usr/bin/env bash
# The desktop app as a GraalVM native executable (experimental; the JVM packages stay the release). Linux x86_64 and
# Windows x86_64. Not macOS: native-image builds there (in about an hour on a 7 GB runner) and passes the self-check,
# but the window fails because GraalVM ships no JDK library shims for macOS and libawt cannot be loaded. Steps:
#   1. the uber jar without ProGuard (native-image keeps only what is reachable itself; ProGuard dropped sqlite-jdbc's
#      native-image feature), without Bouncy Castle's signature files and with the newest META-INF/versions/ entry
#      up to 25 moved to the root (native-image does not read them from the class path);
#   2. GraalVM's tracing agent records reflection, JNI, proxies and resources into one directory from the desktop tests
#      (AGENT_TESTS=0 skips them), the self-check (--self-check) and the app itself for AGENT_SECONDS (under Xvfb on
#      Linux), while java.awt.Robot types, pastes and right-clicks in it (DIW_EXERCISE_INPUT, InputExercise.kt);
#      tools/native-metadata-filter.py then drops what only the tests use. tools/NativeAwtJni.java adds JNI metadata
#      for every callback AWT's native libraries can make (key, mouse and input method events, the clipboard), since a
#      run only records the ones it happened to use and GraalVM registers none of them;
#   3. native-image with GraalVM 25. No heap limit is given: the executable may use up to 80 % of the machine's memory
#      (GraalVM's default MaximumHeapSizePercent), and the proving libraries run outside the heap anyway;
#      On Windows the executable gets a version resource (file description, product name, the version of
#      tools/app-version.sh, copyright from NOTICE) and the app icon (app/icons/app-icon.ico), compiled with rc.exe
#      and linked in, and the build checks that Windows reads them back;
#   4. build/desktop-native/<os>/ holds what is released: the executable, the JDK libraries native-image puts beside
#      it, the JAWT library where Skiko looks for it (the app points java.home at the executable's folder), LICENSE
#      and NOTICE;
#   5. the executable must pass its self-check, show its first screen (DIW_EXIT_AFTER_SECONDS) and take the same
#      typing, pasting and right-clicks as the JVM did (skipped with a warning when Robot did not work under the JVM).
#      The self-check results and the smoke run's stderr go to build/desktop-native/check-<os>/ (a CI artifact of
#      their own), not into the released folder.
# Needs GRAALVM_HOME (GraalVM 25), ANDROID_HOME, Python 3 and the full git history (for the version); on Linux
# xvfb-run, on Windows Visual Studio's C++ tools (found with vswhere when cl.exe is not on the PATH) and rc.exe of the
# Windows SDK. NATIVE_IMAGE_XMX caps native-image's own memory (about 11 GB are needed). Usage: tools/desktop-native.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${GRAALVM_HOME:?Set GRAALVM_HOME to GraalVM 25}"
case "$(uname -s)" in
    Linux) os=linux; exe=diw-desktop ;;
    MINGW* | MSYS* | CYGWIN*) os=windows; exe=diw-desktop.exe ;;
    Darwin) echo "macOS is not supported: GraalVM's AWT cannot load libawt there" >&2; exit 1 ;;
    *) echo "Unsupported host $(uname -s)" >&2; exit 1 ;;
esac
python=$(command -v python3 || command -v python)
graal=$GRAALVM_HOME
[ "$os" = windows ] && graal=$(cygpath -u "$GRAALVM_HOME")
java="$graal/bin/java"
out=build/desktop-native/$os
work=build/desktop-native/work-$os
check=build/desktop-native/check-$os
meta=$work/meta
rm -rf "$out" "$work" "$check" && mkdir -p "$out" "$meta" "$check"
# Paths handed to Gradle and to Windows programs.
native_path() { if [ "$os" = windows ]; then cygpath -w "$PWD/$1"; else echo "$PWD/$1"; fi; }

# On Linux the window needs a display; elsewhere the runner's own desktop session is used.
with_display() { if [ "$os" = linux ]; then xvfb-run -a -s "-screen 0 1280x900x24" "$@"; else "$@"; fi; }

echo "== uber jar"
./gradlew --no-daemon -q :app:packageUberJarForCurrentOS
jar=$(ls -t app/build/compose/jars/*.jar 2>/dev/null | grep -v -- '-release\.jar$' | head -1 || true)
[ -n "$jar" ] || { echo "No uber jar" >&2; exit 1; }
"$python" -I - "$jar" "$work/app.jar" <<'PY'
import re, sys, zipfile
signature = re.compile(r"META-INF/[^/]+\.(SF|RSA|DSA|EC)$", re.I)
versioned = re.compile(r"META-INF/versions/(\d+)/(.+)$")
with zipfile.ZipFile(sys.argv[1]) as source, zipfile.ZipFile(sys.argv[2], "w", zipfile.ZIP_DEFLATED) as target:
    entries = [i for i in source.infolist() if not signature.match(i.filename)]
    # The newest version up to 25 of each versioned entry replaces the base one, as a Java 25 runtime would pick it.
    best = {}
    for info in entries:
        m = versioned.match(info.filename)
        if m and int(m[1]) <= 25 and not m[2].endswith("/") and m[2] != "module-info.class":
            if m[2] not in best or int(m[1]) > best[m[2]][0]:
                best[m[2]] = (int(m[1]), info)
    # Read before writing: writestr() moves a ZipInfo's offset to the target file.
    promoted = {name: (info.date_time, source.read(info)) for name, (_, info) in best.items()}
    for info in entries:
        if info.filename not in promoted:
            target.writestr(info, source.read(info))
    for name, (date_time, data) in promoted.items():
        target.writestr(zipfile.ZipInfo(name, date_time), data, zipfile.ZIP_DEFLATED)
    print(f"app.jar: {len(promoted)} versioned entries flattened")
PY

echo "== tracing agent"
if [ "${AGENT_TESTS:-1}" = 1 ]; then
    # A test that fails only under the agent's slowdown still leaves what it reached; the build goes on.
    ./gradlew --no-daemon -q :app:desktopTest "-Pdiw.nativeAgent=$(native_path "$meta")" \
        || echo "::warning::desktop tests failed under the tracing agent; their metadata is kept"
    "$python" -I tools/native-metadata-filter.py "$meta"
fi
agent=(-agentlib:native-image-agent=config-merge-dir="$meta" --add-modules=java.smartcardio
    --add-opens=java.smartcardio/sun.security.smartcardio=ALL-UNNAMED -Dfile.encoding=UTF-8 -jar "$work/app.jar")
with_display "$java" "${agent[@]}" --self-check "$work/self-check-jvm.txt" || { cat "$work/self-check-jvm.txt" || true; exit 1; }
# The app closes itself after AGENT_SECONDS through a normal exit, so the agent writes what it saw. Exit code 3 or 4:
# the input exercise failed under the JVM too (Robot cannot drive this desktop), so the native run does not repeat it.
exercise=1
code=0
DIW_WALLET_HOME="$work/home" DIW_EXIT_AFTER_SECONDS="${AGENT_SECONDS:-60}" DIW_EXERCISE_INPUT=1 \
    with_display "$java" "${agent[@]}" || code=$?
case $code in
    0) ;;
    3|4) exercise=0; echo "::warning::the input exercise failed under the JVM (exit $code); the native executable is not checked for input" ;;
    *) echo "The app failed under the tracing agent (exit $code)" >&2; exit 1 ;;
esac

# JNI callbacks of AWT's native libraries (tools/NativeAwtJni.java), from the libraries and classes of this GraalVM.
awt=$work/awt-jni
mkdir -p "$awt"
libs=()
for name in awt awt_xawt fontmanager jawt lcms mlib_image javajpeg j2pcsc; do
    for f in "$graal/bin/$name.dll" "$graal/lib/lib$name.so"; do
        [ -f "$f" ] && libs+=("$([ "$os" = windows ] && cygpath -w "$f" || echo "$f")")
    done
done
[ ${#libs[@]} -gt 0 ] || { echo "No AWT libraries found in $GRAALVM_HOME" >&2; exit 1; }
"$java" tools/NativeAwtJni.java "$awt/reachability-metadata.json" "${libs[@]}"

# What the agent sees only by chance: AWT's toolkit thread looks up Thread.yield through JNI only when its event loop
# has to wait, so a run may or may not record it, and without it the window's toolkit thread dies. The PC/SC provider
# (javax.smartcardio) is created reflectively and only when a run reaches it with a working PC/SC service, and
# PcscReaders resets its cached context through a private field. Reading the clipboard sorts its flavors through
# java.rmi.MarshalledObject, looked up reflectively; without its constructor every paste throws an AssertionError.
extra=$work/extra
mkdir -p "$extra"
cat > "$extra/reachability-metadata.json" <<'JSON'
{
  "reflection": [
    { "type": "java.lang.Thread", "jniAccessible": true,
      "methods": [ { "name": "yield", "parameterTypes": [] }, { "name": "currentThread", "parameterTypes": [] } ] },
    { "type": "sun.security.smartcardio.SunPCSC", "methods": [ { "name": "<init>", "parameterTypes": [] } ] },
    { "type": "sun.security.smartcardio.SunPCSC$Factory",
      "methods": [ { "name": "<init>", "parameterTypes": [ "java.lang.Object" ] } ] },
    { "type": "sun.security.smartcardio.PCSCTerminals", "fields": [ { "name": "contextId" } ] },
    { "type": "java.rmi.Remote" },
    { "type": "java.rmi.MarshalledObject",
      "methods": [ { "name": "<init>", "parameterTypes": [ "java.lang.Object" ] }, { "name": "get", "parameterTypes": [] } ] },
    { "type": "sun.security.smartcardio.PCSCException", "jniAccessible": true,
      "methods": [ { "name": "<init>", "parameterTypes": [ "int" ] } ] }
  ]
}
JSON

echo "== native-image"
args=(-cp "$work/app.jar" "-H:ConfigurationFileDirectories=$meta,$extra,$awt" --no-fallback -march=compatibility
    -H:+UnlockExperimentalVMOptions -H:+ReportExceptionStackTraces --enable-url-protocols=http,https
    -Dfile.encoding=UTF-8 --add-modules=java.smartcardio
    # Every charset (GBK, Big5 and the Windows code pages in documents and native.encoding) and every locale.
    -H:+AddAllCharsets -H:+IncludeAllLocales
    # Every resource but classes: images, fonts and strings of screens the agent never opened are still there.
    "-H:IncludeResources=.*" "-H:ExcludeResources=.*\\.class\$"
    # A reflection, JNI or resource lookup that the metadata lacks is printed to stderr (with its stack) and then
    # fails as it would without this option, so what is missing shows in the smoke run below and in a user's console.
    --exact-reachability-metadata -R:MissingRegistrationReportingMode=Warn
    # Multipaz 0.103's DcqlQuery.execute (one large suspend function) has a non-reducible loop that the default
    # duplication limit of 10 rejects.
    -H:MaxDuplicationFactor=25
    -o "$out/diw-desktop")
[ -n "${NATIVE_IMAGE_XMX:-}" ] && args+=("-J-Xmx$NATIVE_IMAGE_XMX")
# A window application on Windows, without a console beside it.
[ "$os" = windows ] && args+=(-H:NativeLinkerOption=/SUBSYSTEM:WINDOWS -H:NativeLinkerOption=/ENTRY:mainCRTStartup)

# Windows: the version resource and the icon, linked into the executable as a compiled resource file. The version is
# the one the release names its files with (tools/app-version.sh); the fixed part takes major.minor.patch, the strings
# the whole version (with -pr<n> or -dev, which also marks the file as a prerelease).
if [ "$os" = windows ]; then
    version=$(bash tools/app-version.sh | sed 's/^APP_VERSION=//')
    IFS=. read -r major minor patch <<< "${version%%-*}"
    [[ "$major$minor$patch" =~ ^[0-9]+$ ]] || { echo "Unexpected version $version" >&2; exit 1; }
    flags=0x0L
    [ "$version" = "$major.$minor.$patch" ] || flags=0x2L
    # The first copyright line of NOTICE, so a fork names its own holder; quotes are doubled for rc.
    copyright=$(grep -m1 '^Copyright ' NOTICE | tr -d '\r' | sed 's/"/""/g')
    [ -n "$copyright" ] || { echo "NOTICE has no Copyright line" >&2; exit 1; }
    icon=$(cygpath -w "$PWD/app/icons/app-icon.ico" | sed 's/\\/\\\\/g')
    cat > "$work/diw-desktop.rc" <<RC
1 ICON "$icon"
1 VERSIONINFO
FILEVERSION $major,$minor,$patch,0
PRODUCTVERSION $major,$minor,$patch,0
FILEFLAGSMASK 0x3FL
FILEFLAGS $flags
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName", "DIW MY WALLET"
            VALUE "FileDescription", "DIW MY WALLET"
            VALUE "FileVersion", "$major.$minor.$patch"
            VALUE "InternalName", "diw-desktop"
            VALUE "LegalCopyright", "$copyright. Licensed under the Apache License, Version 2.0."
            VALUE "OriginalFilename", "diw-desktop.exe"
            VALUE "ProductName", "DIW MY WALLET"
            VALUE "ProductVersion", "$version"
            VALUE "Comments", "GraalVM native executable (experimental)"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
RC
    # rc.exe needs no Visual Studio environment for this file (it includes no headers): the PATH, else the newest
    # x64 one of the Windows SDK.
    rc=$(command -v rc.exe || ls -d "/c/Program Files (x86)/Windows Kits/10/bin/"*/x64/rc.exe 2> /dev/null | sort -V | tail -1)
    [ -n "$rc" ] || { echo "rc.exe not found: install the Windows SDK" >&2; exit 1; }
    "$rc" -nologo -fo "$(cygpath -w "$PWD/$work/diw-desktop.res")" "$(cygpath -w "$PWD/$work/diw-desktop.rc")"
    args+=("-H:NativeLinkerOption=$(cygpath -w "$PWD/$work/diw-desktop.res")")
fi
args+=(diw.wallet.app.desktop.MainKt)
if [ "$os" = windows ]; then
    # native-image needs the MSVC environment; a small batch file sets it up and runs native-image in it.
    wrapper=$work/native-image.cmd
    {
        echo "@echo off"
        if ! command -v cl.exe > /dev/null 2>&1; then
            vs=$("/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe" -latest -products '*' \
                -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | tr -d '\r')
            [ -n "$vs" ] || { echo "Visual Studio C++ tools not found" >&2; exit 1; }
            echo "call \"$vs\\VC\\Auxiliary\\Build\\vcvars64.bat\" > nul || exit /b 1"
        fi
        printf '"%s"' "$(cygpath -w "$graal/bin/native-image.cmd")"
        for a in "${args[@]}"; do printf ' "%s"' "$a"; done
        printf '\r\n'
    } > "$wrapper"
    cmd //c "$(cygpath -w "$wrapper")"
else
    "$graal/bin/native-image" "${args[@]}"
fi

# Skiko loads JAWT from java.home: lib/ on Linux, bin/ on Windows (and the executable's own folder, where
# Windows looks for a DLL's dependencies first).
case $os in
    linux) mkdir -p "$out/lib" && cp "$graal/lib/libjawt.so" "$out/lib/" ;;
    windows) mkdir -p "$out/bin" && cp "$graal/bin/jawt.dll" "$out/bin/" && cp "$graal/bin/jawt.dll" "$out/" ;;
esac
# javax.smartcardio's JNI library: native-image treats j2pcsc as a JDK library it links itself, so loadLibrary opens
# nothing; PcscReaders loads this copy beside the executable by path (it calls winscard.dll or opens libpcsclite).
case $os in
    linux) cp "$graal/lib/libj2pcsc.so" "$out/" ;;
    windows) cp "$graal/bin/j2pcsc.dll" "$out/" ;;
esac
# The licence of this project and the notices of what the executable contains (GraalVM, the JDK, the libraries).
cp LICENSE NOTICE "$out/"

# Windows reads the version and the icon back from the executable as Explorer shows them.
if [ "$os" = windows ]; then
    cat > "$work/check-resources.ps1" <<'PS'
$ErrorActionPreference = "Stop"
$info = (Get-Item -LiteralPath $env:EXE).VersionInfo
Write-Host ("FileDescription={0} ProductName={1} FileVersion={2}.{3}.{4}.{5} ProductVersion={6}" -f $info.FileDescription,
    $info.ProductName, $info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart, $info.ProductVersion)
Write-Host "LegalCopyright=$($info.LegalCopyright)"
if ($info.ProductVersion -ne $env:VERSION -or $info.ProductName -ne "DIW MY WALLET" -or -not $info.LegalCopyright) { exit 1 }
Add-Type -Namespace Diw -Name Shell -MemberDefinition @'
[DllImport("shell32.dll", CharSet = CharSet.Unicode)]
public static extern uint ExtractIconEx(string file, int index, System.IntPtr[] large, System.IntPtr[] small, uint count);
'@
$icons = [Diw.Shell]::ExtractIconEx($env:EXE, -1, $null, $null, 0)
Write-Host "Icons=$icons"
if ($icons -lt 1) { exit 1 }
PS
    EXE=$(cygpath -w "$PWD/$out/$exe") VERSION=$version \
        powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$(cygpath -w "$PWD/$work/check-resources.ps1")" \
        || { echo "The executable lacks its version resource or icon" >&2; exit 1; }
fi

echo "== native executable"
code=0
with_display "$out/$exe" --self-check "$work/self-check-native.txt" || code=$?
cat "$work/self-check-native.txt" || true
cp "$work/self-check-jvm.txt" "$check/self-check-jvm.txt"
cp "$work/self-check-native.txt" "$check/self-check.txt" 2> /dev/null || true
[ "$code" = 0 ] || { echo "The native self-check failed (exit $code)" >&2; exit 1; }
# PC/SC never fails the self-check (a runner may have no service), but the native executable must reach it exactly as
# the JVM did on the same machine: a different result means a library or registration the image lacks.
jvm_pcsc=$(grep "^self-check pcsc ok" "$work/self-check-jvm.txt" | tr -d '\r' || true)
native_pcsc=$(grep "^self-check pcsc ok" "$work/self-check-native.txt" | tr -d '\r' || true)
if [ "$jvm_pcsc" != "$native_pcsc" ]; then
    echo "PC/SC differs from the JVM: JVM \"$jvm_pcsc\", native \"$native_pcsc\"" >&2
    exit 1
fi
code=0
DIW_WALLET_HOME="$work/smoke" DIW_EXIT_AFTER_SECONDS="${SMOKE_SECONDS:-30}" DIW_EXERCISE_INPUT=$exercise \
    with_display "$out/$exe" 2> "$work/smoke-stderr.txt" || code=$?
# Missing registrations the run hit, once each, then the rest of stderr; the whole file goes into the check artifact.
cp "$work/smoke-stderr.txt" "$check/smoke-stderr.txt"
missing=$(grep -E "Missing[A-Za-z]*RegistrationError|MissingRegistration" "$work/smoke-stderr.txt" | sort | uniq -c | sort -rn || true)
if [ -n "$missing" ]; then
    echo "::warning::the native executable hit missing registrations (see smoke-stderr.txt in the native-check-$os artifact)"
    echo "$missing" | head -200
fi
head -c 200000 "$work/smoke-stderr.txt"
case $code in
    0) ;;
    3) echo "The native executable did not take keyboard, clipboard or right-click input (exit 3)" >&2; exit 1 ;;
    # Robot's input did not reach the window, but a click and keys posted through AWT's event queue reached the PIN
    # field: AWT and Compose handle input, and the CI desktop kept the window from the foreground. Checked on a real
    # desktop instead; the executable is still uploaded.
    4) echo "::warning::Robot input did not reach the native window on this desktop; input posted through AWT worked (exit 4)" ;;
    *) echo "The native executable did not show its first screen (exit $code)" >&2; exit 1 ;;
esac
ls -l "$out"
echo "Built $out/$exe"
