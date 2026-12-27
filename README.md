# Sluice for Android

Android companion for [Sluice](../sluice). It pairs with Sluice on the Mac, installs and trusts the Sluice CA, and starts an on-device VPN that sends HTTP traffic to the paired computer.

This app is not submitted to Google Play.

## Pairing

Scan the QR code shown by Sluice Desktop. The code contains:

```
https://android.sluice.page/connect/?data=<base64url JSON>
```

The JSON is `{"addresses":["<lan ip>",...],"port":<port>,"certFingerprint":"<base64 SPKI SHA-256>"}`. The app also accepts `sluice://` links with the same `data` parameter.

The CA is fetched from the Mac with `GET http://<desktop-ip>:<port>/config` and `Host: android.sluice.page`. Older `httptoolkit.tech` hosts remain only as a hidden fallback.

After the CA is trusted, **Test interception** opens `https://amiusing.sluice.page/`.

## User flow

1. Scan the Sluice QR code.
2. Accept the VPN prompt.
3. Install and trust the Sluice certificate. On a rooted device the app can install the CA as a system certificate until reboot, using the same `subject_hash_old` path as Sluice Desktop over adb.
4. The app shows Connected.

## Build

```sh
./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```
