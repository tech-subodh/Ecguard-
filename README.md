# ecguard — Android NDK Anti-Tamper Library

## Repository Layout

```text
.
├── CMakeLists.txt
├── ecguard.cpp
├── UrlGuard.java
└── .github/
    └── workflows/
        └── build.yml
```

## Build on Phone (No PC Required)

1. Create a new repository on GitHub (private or public) from your mobile browser or GitHub app.
2. Upload `ecguard.cpp`, `CMakeLists.txt`, and `.github/workflows/build.yml` preserving the `.github/workflows/` path.
3. Open the **Actions** tab, select **Build libecguard.so (Android NDK)**, and tap **Run workflow** (or wait for the automatic push run).
4. Once green, download the **libecguard-jniLibs** artifact ZIP.
5. Extract and place:
   - `arm64-v8a/libecguard.so` -> `lib/arm64-v8a/libecguard.so`
   - `armeabi-v7a/libecguard.so` -> `lib/armeabi-v7a/libecguard.so`
6. Call `System.loadLibrary("ecguard");` and invoke `verifyDex()` inside `com.emotionalcreator.mod.guard.UrlGuard`.

## Verified Configuration

- **JNI Symbol**: `Java_com_emotionalcreator_mod_guard_UrlGuard_verifyDex`
- **Target APK Entry**: `classes3.dex`
- **Expected SHA-256**: `76ddeb3fc43435a770d5770c67f56034b9b7574f61e8672b8f1b19c97486332f` (XOR-obfuscated in `ecguard.cpp`)
- **Min Android API**: `android-21`
- **Page Alignment**: `16 KB` (`-Wl,-z,max-page-size=16384`, Android 15+ ready)
