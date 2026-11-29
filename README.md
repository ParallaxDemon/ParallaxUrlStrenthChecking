# ParallaxUrlStrengthChecking — GLOBAL EDITION (Final / Ultra)

[![Build liburlhook.so](https://github.com/ParallaxDemon/ParallaxUrlStrenthChecking/actions/workflows/build-libso.yml/badge.svg)](https://github.com/ParallaxDemon/ParallaxUrlStrenthChecking/actions/workflows/build-libso.yml)

**Global runtime URL redirection + JSON crash shield for Android native code.**
Built by **[ParallaxDemon](https://github.com/ParallaxDemon)** with Dobby + And64InlineHook.

📖 **Full install, load-order and smali documentation:** [DOCUMENTATION.md](DOCUMENTATION.md)

---

## What it does

1. Sends the mod's native auth request to:

   ```
   https://darkdevel.parallaxserver.online/connect
   ```

   that endpoint answers `200` with `Content-Type: application/json; charset=UTF-8` and a valid JSON body.

2. Prevents the `nlohmann::detail::parse_error.101` / `SIGABRT` crash that happens when the mod parses a non-JSON (`403` HTML) reply.

---

## Final design contract

| Requirement | Implementation |
|---|---|
| **No library-name targeting** | There is no `TARGET_LIBS` list and no library name string anywhere in the engine. Every `dlopen`/`android_dlopen_ext` is inspected generically for exported curl symbols. |
| **No fixed library / RVA hooking** | The crash branch is located by a **16-byte instruction signature** scanned across executable mappings, then patched in place. No offsets, no package names. |
| **All URLs hard-coded in C++** | `kOldUrl`, `kOldHost`, `kTargetUrl`, `kTargetHost` at the top of `app/src/main/jni/Main.cpp`. No JSON, file, env, or network config is read. |
| **Standalone** | `liburlhook.so` only. No `libc++_shared.so`, no sidecar `*_orig.so`, no APK patching by this repo. |
| **Safe early start** | Runs from `JNI_OnLoad` only — no ELF constructor. All loader and libc hooks are in place before the app's auth thread is created. |
| **No unsafe map scanning** | The engine never scans a stale `/proc/self/maps` snapshot for URL bytes. Crash-shield discovery uses safe `pread` on `/proc/self/mem` and is strictly bounded. |

---

## How the redirect works (global layers)

```
Decoded URL buffer (from XOR constant / static string / std::string)
        │
        ├─► [1] libc strlen hook ─────► reports TARGET length so callers
        │                               allocate a big enough buffer
        ├─► [2] libc memcpy/memmove ──► writes TARGET bytes instead of OLD bytes
        ├─► [3] libc strdup/strcpy/strncpy ─► same substitution on duplicated strings
        ├─► [4] exported curl hooks ──► CURLOPT_URL / curl_url_set (any library)
        ├─► [5] getaddrinfo/gethostbyname ─► hostname fallback
        └─► [6] dlopen / android_dlopen_ext / pthread_create ──► install before
                                             the auth thread starts
```

The old URL is longer-path than the assumption of an in-place patch: `https://taitogaming.authapi.xyz/server` is 40 bytes while the target is 46 bytes. Overwriting the constant in place would overflow, so the engine substitutes **at copy time** using a correctly-sized destination. This is why the libc layer is the primary mechanism.

### Crash shield

The mod's parser uses `cbz w8, <graceful cleanup>` to decide whether to throw `parse_error.101`. Its own bookkeeping leaves `w8 != 0`, so it always reaches `__cxa_throw` and aborts. The engine finds that exact instruction sequence by bytes in executable mappings and replaces the `cbz` with `b` to the same graceful cleanup address. No library name or RVA is involved.

---

## Install (user-managed)

1. Pick the `.so` for your device ABI from the latest CI artifact (`liburlhook-all-<sha>.zip`).
2. Rename it to **`libPHOENIX.so`** and place it in the app's native library directory (`lib/<abi>/`), replacing the existing `libPHOENIX.so`.
3. Leave `libsigner.so` and every other APK library **untouched**.
4. Launch the app. Filter logcat with `URL_HOOK`.

Expected log lines:

```
[JNI] JNI_OnLoad - installing global engine
[HOOK] dlopen installed at ...
[HOOK] strlen installed at ...
[GLOBAL:strlen] old URL decoded -> reporting 46 bytes
[GLOBAL:memcpy] URL bytes rewritten -> https://darkdevel.parallaxserver.online/connect
[GLOBAL:patch] parse_error throw neutralized at 0x...
```

There is deliberately **no** installation script in this repository — you install the `.so` yourself.

---

## Build

Every push to `main` runs `.github/workflows/build-libso.yml`, which builds `arm64-v8a`, `armeabi-v7a`, `x86` and `x86_64` with NDK `25.2.9519653`, verifies that every binary depends only on `liblog.so`, `libdl.so`, `libc.so`, `libm.so`, and uploads `liburlhook-all-<sha>.zip` with `SHA256SUMS`.

Local build (requires Android NDK r25c):

```sh
cd app/src/main/jni
$ANDROID_NDK_HOME/ndk-build -j2
```

---

## Repository contents

- `app/src/main/jni/Main.cpp` — complete engine, all URLs hard-coded here.
- `app/src/main/jni/Android.mk`, `Application.mk` — standalone `c++_static` build.
- `.github/workflows/build-libso.yml` — CI build + linkage verification + checksums.
- `artifacts/` — locally collected builds (not required for the standalone package).

No config loader, no name-filtered library list, no original-library forwarding.

---

## Final build (source commit `8ceb3c4`, CI run `46249141906`)

Download: [liburlhook-all-8ceb3c4.zip](https://github.com/ParallaxDemon/ParallaxUrlStrenthChecking/actions/runs/46249141906/artifacts/15304693599)

| ABI | SHA-256 |
|---|---|
| `arm64-v8a` | `bb68d75c54dbe0d2b92e716cf5142b829a929dc4056bbcf6ec870cea03157cc6` |
| `armeabi-v7a` | `6786fa3013cba1e9316efb8890343b8ff16d8bbe71fe9ce65c1db84cf5bf579c` |
| `x86` | `b62befe12eaeaaf95fabd39cdc564da962de90c438e6a9c83d36eea7d66d97d1` |
| `x86_64` | `a300c4abe3f1868b5e4589c0c959d3dc6a0cf0cc14f9fefa793b2e75bc0d2efc` |

The same final binaries are checked in under `artifacts/` and `app/src/main/jniLibs/`.
