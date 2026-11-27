# Genz Reese Decryptor (diagnostic starter)

Android Studio project for inspecting Reese Tunnel `.RT` files locally.

## Included
- Android Storage Access Framework file picker (no broad storage permission)
- Password entry field (not persisted or transmitted)
- File size, SHA-256, first-byte signature, entropy estimate and printable-string scan
- Diagnostic report export
- Local-only processing; no network permission

## Important limitation
This starter does **not** decrypt Reese Tunnel's proprietary RSE5 format. The supplied Reese Tunnel APK contains native libraries with RSE5 JNI entry points, but the APK is a compiled third-party application, not a documented SDK or format specification. This project does not copy or redistribute those proprietary libraries and does not claim that a password-only attempt has succeeded. Add decryption only through a documented, authorized Reese Tunnel export/decryption interface or SDK.

## Build
1. Open this folder in Android Studio.
2. Allow Gradle sync (Android Gradle Plugin 8.7.3, Kotlin 2.0.21).
3. Build > Build Bundle(s) / APK(s) > Build APK(s).
4. Install the debug APK on your Android device.

Package: `com.genz.reese`  
Minimum Android: 8.0 (API 26)  
Target SDK: 35
