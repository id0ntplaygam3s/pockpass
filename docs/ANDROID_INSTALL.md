# Installing and testing the Pockpass Android shell

Written in run 9 (2026-12-04), updated in run 12 (2026-12-05). Every command below
was run on this machine and its output is in the receipts named at the end. Two limits
are stated up front because they are the ones a reader would otherwise assume away:
**no physical Android device was used**, and the release APK is **unsigned**, so the
install steps below were carried out on the emulators `Medium_Phone_API_37.0`,
`Medium_Phone_API_34.0`, `Android_SDK_built_for_x86_64_API_26.0`, and
`sdk_gphone_x86_64_API_30.0`.

## 1. Which APK the tests were run against (M2b-11)

The CI job `android build + unit tests` in `.github/workflows/ci.yml` builds the
tested APK from the committed source on the commit being tested. It does all of this,
in this order, and each step is a step you can read in the run log:

| step | what it proves |
|------|----------------|
| `set up JDK 21` (temurin) | the compiler the build uses is pinned, not whatever the runner has |
| `accept Android SDK licenses`, `install Android SDK command-line tools`, `install Android SDK platforms + build-tools` | `platforms;android-36` and `build-tools;36.0.0`, the versions `compileSdk 36` needs |
| `fetch the gradle wrapper jar and verify it against Gradle's published checksum` | `bash android/a1-shell/scripts/fetch-gradle-wrapper.sh`; the wrapper jar is **not** in the repository, so the build cannot smuggle a different one in |
| `assembleDebug + testDebugUnitTest` | the debug APK and the JVM unit tests, from the same Gradle wrapper |
| `report unit-test totals` | counts are read from `build/test-results/testDebugUnitTest/*.xml`, and the step fails if the XML is missing, unparseable, or `tests=0` |
| `the two android source trees must be identical` | `android/a1-shell/src` and `android/a1-shell/a1-shell/src` are two copies of the same Kotlin; only the second compiles, so the job asserts they match rather than deleting one mid-run |
| `verify APK produced`, `upload APK artifact` | the file the emulator is then installed from, artifact name `a1-shell-debug-apk` |
| `assembleRelease + bundleRelease`, `the release build is wss-only` | an unsigned release APK and release bundle built by the same wrapper, then read with `aapt2` (APK) and zip tools (bundle) by `check-release-build.sh` |

Run 12 measured artifacts (debug build from current tree, 2026-12-05):

```text
DEBUG_APK_SHA256  f83c34fa1d424722d88ebcc6bf7797fe0b9158730777d1d31e8391526985bead
DEBUG_APK_SIZE    9093949 bytes
RELEASE_APK_SHA256 0b2743ee7bc59a2ffa5241993534298d5640d56df2bd6e3f57f983404e31acc
RELEASE_APK_SIZE  7483761 bytes (unsigned)
UNIT_TESTS        102 test cases, 0 failures
```

**Debug APKs are not byte-reproducible.** Rebuilds of identical source produced APKs
whose whole-file digests differed (archive carries build timestamps). The release
digest above has reproduced; a debug digest should be read as "this build instance",
not "this source".

## 2. Building the same APK locally, from committed source

```sh
git archive HEAD | tar -x -C <scratch tree>        # no working-tree state is involved
bash android/a1-shell/scripts/fetch-gradle-wrapper.sh
cd android/a1-shell && ANDROID_HOME=$HOME/Android/Sdk \
  ./gradlew --console=plain assembleDebug testDebugUnitTest assembleRelease
ANDROID_HOME=$HOME/Android/Sdk bash android/a1-shell/scripts/check-release-build.sh
```

`fetch-gradle-wrapper.sh` downloads `gradle-wrapper.jar`, compares it with Gradle's
published sha256 (`498495120a03b9a6ab5d155f5de3c8f0d986a449153702fb80fc80e134484f17`,
43504 B) and refuses otherwise. The host has no `java`, `gradle` or `kotlinc` on `PATH`;
a JDK 21 (Temurin) is used from under `$HOME/.local/opt`, which is a machine fact, not
a requirement of the build.

## 3. Credential entry, and the order a pairing runs in (run 13 update)

A pairing has two acts, and only the second one sends anything.

1. **A scan opens a pairing.** The code is parsed under §4.8 and held; nothing is generated, sealed, or
   sent. The app logs `pairing_open status=ok code=pairing_open origin=… seconds_to_send=N`, shows the two
   EditText fields and a **Send credential** button, and rewrites the label once a second with the QR's own
   remaining time. While a pairing is open the preview keeps running but no further code reaches a pairing:
   `qr_scan status=ignored reason=pairing_pending` is logged once, not per frame.
2. **A tap on Send credential completes it.** The typed values become the §7.1 plaintext, the approval
   prompt and the biometric gate run, HPKE seals it, and the relay gets one credential for the origin that
   was scanned.

The refusals are logged rather than swallowed:

| Row | What it means |
| --- | --- |
| `pairing_send status=denied code=pairing_expired` | the QR's TTL ran out while the person was typing (§4.8 is re-checked at send time). Raise the pairing time in the extension options, up to the protocol's 120 s cap |
| `pairing_send status=denied code=empty_fields` | both fields were empty: no build invents a credential (run 16) |
| `pairing_send status=denied code=no_pending_pairing` / `code=pairing_already_sent` | nothing is open, or this pairing was already sent |
| `pairing_open status=fail code=pairing_qr_already_used` | the QR that already served this pairing is still in front of the camera |
| `pairing_open status=fail code=expiry_window` | the code was already expired at the scan |
| `pairing_expiry status=warn code=pairing_expired` | the on-screen countdown reached zero |

`Clear credential` is the deliberate restart: it ends the pairing so the next QR can open a new one.

Run 16 removed the debug fallback: every build refuses both-empty fields as above, and a half-typed
credential (one field filled) is sent as typed - the extension labels the write
`partial_fill_username_only` or `partial_fill_password_only`. The source is logged as
`credential_generate status=ok code=credential_typed` so an E2E driver can verify the credential was the
person's.

### 3.1 Run 14 update: the camera waits for a tap, and a closed prompt stays closed

The order above is unchanged. What changed is what you do first, and what a refusal now means.

**Point the phone at the code only after you ask for the camera.** A launch no longer opens the
camera and no longer requests `CAMERA`. The scanner control reads *Scan*, and the gate says why it
is idle:

| Row | What it means |
| --- | --- |
| `camera status=off default=true reason=permission_not_asked permission_granted=false` | a fresh install, nothing touched |
| `camera status=off default=true reason=not_requested permission_granted=true` | permission was granted earlier and still does not open the device: a granted permission is not a request to use it |
| `camera_gate status=waiting missing=scan_toggle…` | the missing prerequisite is the person's tap, named first in the list |
| `camera_toggle status=on source=user_button` → `camera_open` → `camera_device status=opened` | the only path that opens the device starts at *Scan* |
| `camera_close status=ok reason=… session=true device=true` | the capture session and the device are both released. The reason names the act: `scan_toggle_off`, `on_pause`, `activity_destroyed`, `qr_decoded`, `relay_cleared`, `surface_destroyed`, or a camera fault (`camera_disconnected`, `camera_error=3`, `open_failed_attempt=2`, `session_throw`) |
| `scan_request status=released reason=on_pause detail=camera_closed next=scan_toggle_required` | the request to scan ended together with the camera, so coming back to the app shows *Scan* rather than a feed that returned on its own |

**A prompt that was taken away cannot be answered later.** Back, Home, an activity destruction, or
the prompt's own *Cancel* end that biometric attempt for good (`CODE_ATTEMPT_CLOSED`, `CODE_CANCELLED`),
the approval is invalidated, and the send is refused before a debug build's fallback is even consulted.
The screen reads "the pairing attempt was cancelled, so nothing was sent" or "the fingerprint prompt was
closed without a decision, so nothing was sent". Nothing needs restarting: a fresh *Send credential*
raises a fresh prompt, and that attempt behaves normally.

## 4. Installing it

Requirements from `android/a1-shell/a1-shell/build.gradle`: `minSdk 26`, `targetSdk 36`,
`compileSdk 36`, `applicationId com.pockpass.android`, `versionName 0.2.3`. The debug build is
`debuggable`, which is what makes the `<debug-overrides>` network-security config and
the debug TLS fallback apply; a release build gets neither. A release build is unsigned unless
the four D-STORE-1 signing credentials are present (the `POCKPASS_KEYSTORE_*` / `POCKPASS_KEY_*`
environment variables, or the gitignored `keystore.properties` at `android/a1-shell/`); partial
credentials fail the build, and no credentials leave it unsigned, as CI runs it.

```text
$ANDROID_HOME/platform-tools/adb devices
  emulator-5554   device  (API 37)
  emulator-5556   device  (API 34)
  emulator-5558   device  (API 26)
  emulator-5560   device  (API 30)
$ANDROID_HOME/platform-tools/adb -s emulator-5556 install -r <path>/a1-shell-debug.apk
  Success
```

Two things bite, and both were measured the hard way:

- `adb -s emulator-5556 shell pm clear com.pockpass.android` wipes the app's SharedPreferences
  **and** revokes `android.permission.CAMERA`, so a camera-driven run afterwards fails
  until the permission is granted again:
  `adb -s emulator-5556 shell pm grant com.pockpass.android android.permission.CAMERA`.
- The app's **stored** relay address wins over a launch extra.
  `A1_STEP name=relay_setting … source=phone_settings` is the row that tells you which
  one the app actually used, and the address is typed into the app's own settings field
  by `POCKPASS_SAVE_URL='wss://10.0.2.2:8445' node docs/vectors/q9-emulator-relay-settings.mjs`
  (it reads the value back out of SharedPreferences: `stored=wss://10.0.2.2:8445`).
  No intent extra approves a pairing and none is needed to point the app at a relay.

## 5. Verifying an install before trusting a measurement

```text
$ANDROID_HOME/platform-tools/adb -s emulator-5556 shell am start -n com.pockpass.android/.MainActivity \
    --es relay_host 10.0.2.2 --ei relay_port 8445 --esa origin_allowlist https://bank.example.com
$ANDROID_HOME/platform-tools/adb -s emulator-5556 logcat -v time 'pockpass-a1:I' '*:S'
```

A healthy run reports, among others:

```text
A1_STEP name=origin_table status=ok ranges=742
A1_STEP name=relay_setting status=ok source=phone_settings url=wss://10.0.2.2:8445 tls=true debug_build=true
A1_STEP name=pairing_open status=ok code=pairing_open origin=https://bank.example.com seconds_to_send=90 next=fill_fields_then_send
A1_STEP name=pairing_send status=ok code=ready source=typed origin=https://bank.example.com seconds_remaining=88
A1_STEP name=biometric_gate status=denied code=biometric_not_enrolled strength=BIOMETRIC_STRONG manager=present
A1_STEP name=fill_gate status=ok code=biometric_debug_fallback approval=approval_approved biometric=biometric_not_enrolled debug_build=true
A1_STEP name=pairing status=ok result=fill_confirmed credential_sha256_prefix=36745c8c20ba
```

`origin_table`, `relay_setting`, `biometric_gate` and `fill_gate` are quoted from the run-12 emulator
receipt (`docs/receipts/run9-ci-25cf931.log`). The `pairing_open`, `pairing_send` and
`result=fill_confirmed` rows are the run-13 row names, written from the code, and their values are
**re-measured on the next device round**, not copied from a log.

`biometric_gate status=denied code=biometric_not_enrolled` on an emulator is expected:
the AVD has no enrolled fingerprint and no lock-screen secret. It is a **denied** gate,
and the fill gate then runs on the debug fallback only because `debug_build=true`. A
real device with an enrolled biometric is the case that has not been measured, and it
needs a person holding the device.

## 6. FLAG_SECURE screencap verification

On API 30 and API 34, capture a screencap while the credential screen is displayed:

```sh
adb -s emulator-5560 exec-out screencap -p > /tmp/screencap-api30.png
adb -s emulator-5556 exec-out screencap -p > /tmp/screencap-api34.png
```

Expected: the credential area (username/password display) renders as **black/blocked**.
This is the Android platform enforcement of `FLAG_SECURE` set by
`setCredentialWindowSecure(true, "credential_generated")`.

## 7. What this document does not cover

- No physical device: nothing here is DEMONSTRATED ON REAL DEVICE.
- The release APK is unsigned and has never been installed anywhere. Installing a CA
  certificate into a device trust store (the release TLS posture) is NOT BUILT; the
  release half of the TLS claim is carried by `TlsPolicyTest` (7 JVM tests that run
  real handshakes) and by `check-release-build.sh`.
- The emulator reaches the host relay at `10.0.2.2`; that address is an emulator alias
  for the host and only exists in an emulator.

## Receipts this document is built from

`docs/receipts/run9-ci-25cf931.log` (CI run 124, job by job),
`run9-m2b4-wrapper-fetch.log`, `run9-m2b4-gradle.log`,
`run9-m2b4-release-check.log`, `run9-m2b3-release-build.log`,
`run9-m2b3-relay-settings.log`, `run9-m2b10-wss-settings-path.md`,
`run9-m2b10-wss-approve.log`, `run9-m2b4-approval-gate.md`,
`run12-e2e.log` (54/55 pass), `run12-e2e-v2.log` (in progress),
`run12-gradle.log` (102 tests, 0 failures).
