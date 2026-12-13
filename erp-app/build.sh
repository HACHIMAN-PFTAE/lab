#!/usr/bin/env bash
# Build app.apk without Gradle: aapt2 -> javac -> d8 -> zipalign -> apksigner.
# Needs JDK 17+ (javac, keytool) and an Android SDK with platforms;android-34 and
# build-tools;34.0.0. Set ANDROID_HOME (or ANDROID_SDK_ROOT). Works on Linux/macOS
# and in Git Bash on Windows.
#
# Signing: uses $KEYSTORE (+ $KEYSTORE_PASS, $KEY_ALIAS) if set, else creates
# build/debug.keystore. Keep the same keystore between builds, or Android refuses
# to install an update over the previous version.
set -euo pipefail
cd "$(dirname "$0")"

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
[ -n "$SDK" ] || { echo "Set ANDROID_HOME to your Android SDK" >&2; exit 1; }
BT="$SDK/build-tools/34.0.0"
JAR="$SDK/platforms/android-34/android.jar"
[ -f "$JAR" ] || { echo "missing $JAR (sdkmanager 'platforms;android-34')" >&2; exit 1; }

# Windows ships .exe / .bat wrappers
ext() { if [ -e "$BT/$1.exe" ]; then echo "$BT/$1.exe"; elif [ -e "$BT/$1.bat" ]; then echo "$BT/$1.bat"; else echo "$BT/$1"; fi; }
AAPT2=$(ext aapt2); D8=$(ext d8); ZIPALIGN=$(ext zipalign); APKSIGNER=$(ext apksigner)

VERSION_CODE="${VERSION_CODE:-1}"
VERSION_NAME="${VERSION_NAME:-1.0}"

rm -rf build/res.zip build/gen build/classes build/dex build/*.apk
mkdir -p build/gen build/classes build/dex

echo "• resources"
"$AAPT2" compile --dir res -o build/res.zip
"$AAPT2" link -o build/base.apk -I "$JAR" --manifest AndroidManifest.xml -A assets \
  --java build/gen --min-sdk-version 24 --target-sdk-version 34 \
  --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" build/res.zip

echo "• java"
javac -source 8 -target 8 -nowarn -Xlint:-options -encoding UTF-8 \
  -classpath "$JAR" -d build/classes \
  $(find src build/gen -name '*.java' ! -name 'MainActivity2.java')

echo "• dex"
"$D8" --release --min-api 24 --lib "$JAR" --output build/dex $(find build/classes -name '*.class')

echo "• package"
cp build/base.apk build/unsigned.apk
(cd build/dex && jar -uf ../unsigned.apk classes.dex 2>/dev/null) || \
  python3 -c "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1],'a',zipfile.ZIP_DEFLATED); z.write(sys.argv[2],'classes.dex'); z.close()" \
    build/unsigned.apk build/dex/classes.dex
"$ZIPALIGN" -p -f 4 build/unsigned.apk build/aligned.apk

echo "• sign"
KS="${KEYSTORE:-build/debug.keystore}"
KS_PASS="${KEYSTORE_PASS:-android}"
ALIAS="${KEY_ALIAS:-erp}"
if [ ! -f "$KS" ]; then
  keytool -genkeypair -keystore "$KS" -storepass "$KS_PASS" -keypass "$KS_PASS" \
    -alias "$ALIAS" -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Finstein ERP Helper" >/dev/null
fi
"$APKSIGNER" sign --ks "$KS" --ks-pass "pass:$KS_PASS" --ks-key-alias "$ALIAS" \
  --out build/app.apk build/aligned.apk
"$APKSIGNER" verify build/app.apk

echo "✓ build/app.apk"
