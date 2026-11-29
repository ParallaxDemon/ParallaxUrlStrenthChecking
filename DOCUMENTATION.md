# Full Install & Integration Documentation — Parallax Global Engine (FINAL)

> Source commit: `2b4562d`  |  Engine commit: `8ceb3c4`
> Target endpoint: `https://darkdevel.parallaxserver.online/connect`
> Developer: **ParallaxDemon**

---

## 1. Tumhare paas kya hai (file list)

| File | Kya hai | Kya karna hai |
|---|---|---|
| `app/src/main/jni/Main.cpp` | Pura global engine source | Reference / edit URLs yahin karo |
| `artifacts/liburlhook-arm64-v8a/liburlhook.so` | arm64 final binary | Rename karke `libPHOENIX.so` banao |
| `app/src/main/jniLibs/<abi>/liburlhook.so` | Sab ABIs ke binaries | Jis ABI ka device hai wohi use karo |
| `artifacts/standalone/liburlhook-all.zip` | Saath me SHA256SUMS | Verify ke liye |
| `README.md` | Overview | — |

**Koi extra file nahi** — na `libc++_shared.so`, na `*_orig.so`, na config/json.

---

## 2. Load order — kaun kab load hoga (YE SABSE IMPORTANT HAI)

```
┌───────────────────────────────────────────────────────────────┐
│ STEP 1  App: System.loadLibrary("PHOENIX")                    │
│         ↓                                                     │
│         TUMHARI .so load hoti hai (libPHOENIX.so ke naam se)   │
│         JNI_OnLoad → init_engine()                            │
│         ✓ dlopen / android_dlopen_ext hooks                   │
│         ✓ pthread_create hook                                 │
│         ✓ strlen / memcpy / memmove / strdup hooks            │
│         ✓ curl_easy_setopt / curl_url_set hooks               │
│         ✓ getaddrinfo / gethostbyname hooks                   │
│         ✓ signature patch ready                               │
├───────────────────────────────────────────────────────────────┤
│ STEP 2  App: libDART / libDARK (target) load                   │
│         → tumhara hooked dlopen pakadta hai                   │
│         → exported curl symbols scan                          │
├───────────────────────────────────────────────────────────────┤
│ STEP 3  Target XOR blob decode karti hai                      │
│         → hooked strlen  = 46 return                          │
│         → hooked memcpy  = /connect URL bytes                 │
│         → setopt(CURLOPT_URL, target) ✅                      │
├───────────────────────────────────────────────────────────────┤
│ STEP 4  Auth thread create                                    │
│         → pthread_create hook → patch pehle se installed ✅    │
├───────────────────────────────────────────────────────────────┤
│ STEP 5  Server se JSON aata hai → parse → clean exit          │
│         parse_error.101 / SIGABRT nahi ✅                      │
└───────────────────────────────────────────────────────────────┘
```

**Rule:** **Apna lib PEHLE, target lib BAAD ME.** Ulta hua to URL decode aur auth thread hooks se pehle chal jayenge → old URL jayega → 403 HTML → crash.

Isi liye apni `.so` ka naam **`libPHOENIX.so`** hai — yahi first slot hai. Original `libPHOENIX.so` ko forward nahi karte (warna slot chala jayega).

---

## 3. Install — step by step

### 3.1 Backup
```
Original libPHOENIX.so ka backup rakho (agar kabhi wapas chalana ho).
```

### 3.2 ABI chuno
| Device | File |
|---|---|
| arm64 (zyada tar phones) | `artifacts/liburlhook-arm64-v8a/liburlhook.so` |
| 32-bit arm | `app/src/main/jniLibs/armeabi-v7a/liburlhook.so` |
| x86 emulator | `app/src/main/jniLibs/x86/liburlhook.so` |
| x86_64 emulator | `app/src/main/jniLibs/x86_64/liburlhook.so` |

### 3.3 Rename + replace
```sh
cp artifacts/liburlhook-arm64-v8a/liburlhook.so libPHOENIX.so
```
Uski jagah pe rakhо:

```
APK/lib/arm64-v8a/libPHOENIX.so     ← ye naya file hoga
```

Ya agar installed app pe direct kar rahe ho (root / overlay):
```
/data/app/<pkg>-*/lib/arm64/libPHOENIX.so
```

### 3.4 Baaki sab chhodo
```
libDARK.so      → untouched
libsigner.so    → untouched
libanogs.so     → untouched
baaki sab       → untouched
```

### 3.5 (Optional) APK repack — agar APK me daal rahe ho
1. Zip se `lib/<abi>/libPHOENIX.so` replace karo
2. Zip wapas banayo
3. `zipalign -v 4 app.apk aligned.apk`
4. `apksigner sign --ks your.jks --out final.apk aligned.apk`
5. Install

> **Dhyan:** Repack karna zaroori nahi hai agar direct installed app ki lib dir me file replace kar rahe ho.

### 3.6 Launch + verify
```sh
adb logcat -s URL_HOOK:I
```

---

## 4. Smali — kya code add karna hai aur kahan?

## ✅ JAWAB: KUCH NAHI ADD KARNA. Zero smali changes.

### Kyun?

| Cheez | Status |
|---|---|
| `System.loadLibrary("PHOENIX")` | App **pehle se hi** call karta hai (original libPHOENIX isi slot me tha) |
| `com.pandora.core.AppFactory.initRedirect` | App **pehle se hi** call karta hai; hamari `.so` iska JNI implementation deti hai |
| Naya Java method | Nahi chahiye |
| Naya native call | Nahi chahiye |

Hamari `.so` me yah shim hai:
```cpp
Java_com_pandora_core_AppFactory_initRedirect(JNIEnv*, jclass, jstring, jstring)
```
Isliye app ka existing call bina kisi smali edit ke chal jata hai.

---

### 4.1 Verify karo (add **nahi**, sirf dekho)

`com/pandora/core/AppFactory.smali` ya jis class me library load hoti hai, yah pattern dhoondo:

```smali
.method static constructor <clinit>()V
    .locals 1

    const-string v0, "PHOENIX"

    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V

    return-void
.end method
```

Agar ye hai → **kuch mat badlo**. Bas `.so` replace karo.

---

### 4.2 Sirf us case me jahan PHOENIX load hi na ho

Agar kisi build me upar wala `<clinit>` nahi milta, to usi class ke static constructor me yah add karo:

```smali
.method static constructor <clinit>()V
    .locals 1

    const-string v0, "PHOENIX"

    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V

    return-void
.end method
```

⚠️ Agar class me already `<clinit>` hai to uske **andar** sirf ye 2 line insert karo — doosra `<clinit>` mat banao:
```smali
    const-string v0, "PHOENIX"
    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
```

Aur `.locals` ko `0` se `1` karo agar pehle 0 tha.

---

### 4.3 Sirf us case me jahan `initRedirect` declaration na ho

`com/pandora/core/AppFactory.smali` me yah hona chahiye (pehle se hota hai):

```smali
.method public static native initRedirect(Ljava/lang/String;Ljava/lang/String;)V
.end method
```

Agar nahi hai to add karo. **Agar hai to duplicate mat banao.**

---

### 4.4 Kya **nahi** add karna

```smali
# ❌ MAT KARO:
invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V   # doosri lib ke liye
const-string v0, "DARK"        # target lib Ko load mat karo
const-string v0, "signer"      # libsigner touch mat karo
```

Koi hook Java se trigger nahi hota — sab native `JNI_OnLoad` se shuru hota hai.

---

## 5. Expected logcat

```
[JNI] JNI_OnLoad - installing global engine
========================================================
 PARALLAX GLOBAL URL ENGINE - FINAL / ULTRA
 target: https://darkdevel.parallaxserver.online/connect
========================================================
[HOOK] dlopen installed at 0x...
[HOOK] pthread_create installed at 0x...
[HOOK] strlen installed at 0x...
[HOOK] memcpy installed at 0x...
[HOOK] strdup installed at 0x...
[GLOBAL:curl] exported curl symbols found in ...
[GLOBAL:strlen] old URL decoded -> reporting 46 bytes
[GLOBAL:memcpy] URL bytes rewritten -> https://darkdevel.parallaxserver.online/connect
[GLOBAL:patch] parse_error throw neutralized at 0x...
[JNI:initRedirect] '...' | '...'
```

`parse_error.101`, `SIGABRT`, `SIGSEGV` — **nahi** hone chahiye.

---

## 6. Troubleshooting

| Problem | Kya karein |
|---|---|
| Koi `[HOOK] ... installed` nahi | `.so` load hi nahi hui → smali section 4.2 check karo |
| `[GLOBAL:strlen]` nahi aaya | Target lib pehle load ho gayi → load order section 2 check karo |
| `parse_error.101` wapas aaya | `/connect` JSON nahi de raha ya signature patch fail → log dekho |
| `SIGSEGV` early | Purana scanner wala build lag gaya → final hash verify karo |
| App "library not found" | Galat ABI file → section 3.2 |

---

## 7. Final hashes

| ABI | SHA-256 |
|---|---|
| `arm64-v8a` | `bb68d75c54dbe0d2b92e716cf5142b829a929dc4056bbcf6ec870cea03157cc6` |
| `armeabi-v7a` | `6786fa3013cba1e9316efb8890343b8ff16d8bbe71fe9ce65c1db84cf5bf579c` |
| `x86` | `b62befe12eaeaaf95fabd39cdc564da962de90c438e6a9c83d36eea7d66d97d1` |
| `x86_64` | `a300c4abe3f1868b5e4589c0c959d3dc6a0cf0cc14f9fefa793b2e75bc0d2efc` |

Fresh build: https://github.com/ParallaxDemon/ParallaxUrlStrenthChecking/actions/runs/46250898239

---

## 8. Summary (ek line me)

> **Sirf apni `.so` ko `libPHOENIX.so` ke naam se pehle slot me daalo. Baaki sab lib untouched. Smali me kuch add nahi — sirf tab jab PHOENIX load hi na ho (section 4.2).**
