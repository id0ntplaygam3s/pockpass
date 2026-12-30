# Changelog

Notable releases of Pockpass, newest first. The version number is one shared
number carried by three copies - `extension/manifest.json`,
`extension/package.json` and the Android `build.gradle` `versionName` - and
`docs/receipts/check-version-parity.py` (gate G4) fails if they drift. Debug
builds published as GitHub releases are listed too; they are not versioned
releases.

## 0.2.3 - 2026-12-25 (`fe73330`)

- The frame gate's site model is now a dated, pinned full Public Suffix List (B20 closed, D66):
  unrelated tenants on shared platforms (github.io, appspot.com, herokuapp.com, vercel.app,
  netlify.app, pages.dev, blogspot.com and web.app) are no longer same-site and are refused, and
  a host the list does not cover keeps the frozen refusal. The legitimate same-site cases are
  unchanged (`login.bbc.co.uk` / `www.bbc.co.uk`; the gog.com modal-frame flow). Version
  alignment: the Android gradle `versionName` (versionCode stays 3), the extension package
  metadata, the README badge and the Android install doc moved to 0.2.3 with it. The phone app's
  behaviour is unchanged.

## 0.2.2 - 2026-12-24 (`0113f3e`)

- Version alignment: the Android gradle `versionName`, the extension package
  metadata and the Android install doc moved to 0.2.2.

## 0.2.1 - 2026-12-24 (`775cbd2`)

- Session-TTL bounds enforced in the extension popup and options forms: both
  forms validate against `SESSION_TTL_SECONDS_MIN/MAX` imported from the worker
  config instead of hardcoded values. The extension package.json moved to 0.2.1
  with it; the manifest had already moved earlier.

## run-19 debug release - 2026-12-09

- GitHub release "run-19 debug APK (round-4 retest: sections R + S)": asset
  `a1-shell-debug.apk`, 10,187,924 bytes. A debug build, not a versioned
  release.

## run-18 debug release - 2026-12-09

- GitHub release "run-18 debug APK (round-4 retest)": asset
  `a1-shell-debug.apk`, 9,147,914 bytes. A debug build, not a versioned
  release.

## Lineage

0.1.0 first appears in `4e57c1c` (2026-12-01, the commit that staged the
extension); 0.2.0 - 2026-12-10 (`dc8d9d2`); 0.2.1 - 2026-12-24 (`775cbd2`);
0.2.2 - 2026-12-24 (`0113f3e`).
