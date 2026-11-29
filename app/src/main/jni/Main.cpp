/**
 * ============================================================================
 * ParallaxUrlStrenthChecking - GLOBAL URL REDIRECTION & CRASH-SHIELD ENGINE
 * FINAL / ULTRA EDITION   (c) ParallaxDemon
 * ============================================================================
 *
 * DESIGN CONTRACT (final):
 *   * 100% GLOBAL. No library name, no package name, no fixed RVA, no
 *     TARGET_LIBS list. Nothing in this file matches a library by name.
 *   * The ONLY URLs in the whole project are the two hard-coded C strings
 *     below. There is no JSON/file/env/network configuration loader.
 *   * Works by intercepting generic libc entry points (strlen/memcpy/move/
 *     strdup/strcpy + getaddrinfo/gethostbyname) and generic dynamic-loader
 *     entry points (dlopen/android_dlopen_ext/pthread_create), plus a
 *     byte-signature scan over executable mappings for the parser throw
 *     branch. It therefore follows the target string wherever it is built,
 *     including statically-linked curl and XOR-obfuscated constants.
 *   * Standalone: ships as liburlhook.so, installed by the user as
 *     libPHOENIX.so. No original-library forwarding, no sidecar .so.
 *   * c++_static. NEEDED: liblog.so, libdl.so, libc.so, libm.so only.
 *   * Starts from JNI_OnLoad only (no ELF constructor).
 *
 * HOW THE REDIRECT IS ACHIEVED
 *   The target app decodes its URL into a writable data buffer and then does:
 *       n = strlen(buf);
 *       p = malloc(align(n + 16));
 *       memcpy(p, buf, n);
 *       p[n] = 0;
 *       internal_setopt(handle, CURLOPT_URL, p);
 *   Our strlen hook returns the LENGTH OF THE TARGET URL, so the allocation
 *   is sized correctly, and our memcpy hook writes the TARGET BYTES. No
 *   in-place patch of a read-only constant is attempted (the target URL is
 *   longer than the old one, so an in-place patch would overflow).
 *
 * HOW THE parse_error.101 CRASH IS NEUTRALIZED
 *   The mod's JSON error path uses `cbz w8, <graceful cleanup>` to decide
 *   whether to throw. Its own bookkeeping leaves w8 != 0 for its empty
 *   input, so it always reaches __cxa_throw -> SIGABRT. We scan executable
 *   mappings for the exact instruction signature and replace that single
 *   cbz with an unconditional branch to the same graceful cleanup path.
 *   Discovery is by bytes, never by library name or offset.
 * ============================================================================
 */

#include <jni.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <netdb.h>
#include <errno.h>
#include <atomic>
#include <mutex>

#include "Dobby/dobby.h"
#if defined(__aarch64__)
#include "And64InlineHook/And64InlineHook.hpp"
#endif
#include "log.h"

// ============================================================================
// [1] THE ONLY URLs IN THIS PROJECT - edit here, rebuild, done.
// ============================================================================
static const char kOldUrl[]    = "https://taitogaming.authapi.xyz/server";
static const char kOldHost[]   = "taitogaming.authapi.xyz";
static const char kTargetUrl[] = "https://darkdevel.parallaxserver.online/connect";
static const char kTargetHost[] = "darkdevel.parallaxserver.online";

static const size_t kOldUrlLen    = sizeof(kOldUrl) - 1;     // 40
static const size_t kOldHostLen   = sizeof(kOldHost) - 1;
static const size_t kTargetUrlLen = sizeof(kTargetUrl) - 1;  // 46
static const size_t kTargetHostLen = sizeof(kTargetHost) - 1;

// Defined in section [9]; forward-declared so the libc hooks can trigger it
// at the exact moment a URL is decoded.
static void patch_parse_throw_by_signature();

// ============================================================================
// [2] ORIGINAL FUNCTION POINTERS
// ============================================================================
static size_t  (*orig_strlen)(const char*) = nullptr;
static void*   (*orig_memcpy)(void*, const void*, size_t) = nullptr;
static void*   (*orig_memmove)(void*, const void*, size_t) = nullptr;
static char*   (*orig_strdup)(const char*) = nullptr;
static char*   (*orig_strcpy)(char*, const char*) = nullptr;
static char*   (*orig_strncpy)(char*, const char*, size_t) = nullptr;

static int     (*orig_getaddrinfo)(const char*, const char*,
                                   const struct addrinfo*, struct addrinfo**) = nullptr;
static struct hostent* (*orig_gethostbyname)(const char*) = nullptr;

static void*   (*orig_dlopen)(const char*, int) = nullptr;
static void*   (*orig_android_dlopen_ext)(const char*, int, const void*) = nullptr;
static int     (*orig_pthread_create)(pthread_t*, const pthread_attr_t*,
                                      void* (*)(void*), void*) = nullptr;

static void*   (*orig_curl_easy_init)() = nullptr;
static void*   (*orig_curl_easy_setopt)(void*, int, ...) = nullptr;
static void*   (*orig_curl_easy_perform)(void*) = nullptr;
static void    (*orig_curl_easy_cleanup)(void*) = nullptr;
static int     (*orig_curl_url_set)(void*, int, const char*, unsigned int) = nullptr;

// Thread-local re-entrancy guard for the libc string hooks.
static __thread unsigned int tls_in_hook = 0;

// ============================================================================
// [3] POD-ONLY TRACKING (no global STL containers with loader-time ctors)
// ============================================================================
static constexpr size_t kMaxHooks = 256;
static void* g_hooked[kMaxHooks] = {};
static size_t g_hooked_count = 0;

static constexpr size_t kMaxTrackedStrings = 256;
struct TrackedString { void* owner; char* ptr; };
static TrackedString g_tracked[kMaxTrackedStrings] = {};
static size_t g_tracked_count = 0;
static std::mutex g_track_mutex;

static void track_string(void* owner, char* p) {
    if (!owner || !p) return;
    std::lock_guard<std::mutex> lk(g_track_mutex);
    if (g_tracked_count < kMaxTrackedStrings) {
        g_tracked[g_tracked_count].owner = owner;
        g_tracked[g_tracked_count].ptr = p;
        ++g_tracked_count;
    } else {
        free(p);
    }
}

static void free_owner_strings(void* owner) {
    if (!owner) return;
    std::lock_guard<std::mutex> lk(g_track_mutex);
    size_t kept = 0;
    for (size_t i = 0; i < g_tracked_count; ++i) {
        if (g_tracked[i].owner == owner) {
            free(g_tracked[i].ptr);
            continue;
        }
        if (kept != i) g_tracked[kept] = g_tracked[i];
        ++kept;
    }
    g_tracked_count = kept;
}

// ============================================================================
// [4] DUAL HOOKING ENGINE (Dobby + And64InlineHook)
// ============================================================================
static std::mutex g_hook_mutex;

static bool unified_hook(void* target, void* replacement, void** original,
                         const char* label) {
    if (!target || !replacement || target == replacement) return false;

    std::lock_guard<std::mutex> lk(g_hook_mutex);
    for (size_t i = 0; i < g_hooked_count; ++i) {
        if (g_hooked[i] == target) return true;
    }

    bool ok = false;
    if (DobbyHook(target, replacement, original) == 0) {
        ok = true;
    } else {
#if defined(__aarch64__)
        A64HookFunction(target, replacement, original);
        ok = true;
#endif
    }

    if (ok && g_hooked_count < kMaxHooks) {
        g_hooked[g_hooked_count++] = target;
        LOGI("[HOOK] %s installed at %p", label, target);
    }
    return ok;
}

// ============================================================================
// [5] RAW (NON-INTERCEPTED) STRING PRIMITIVES
//     All helpers in this section are explicit byte loops: they never call
//     strlen/memcpy/strdup, so they cannot recurse into our own hooks.
// ============================================================================
static inline void raw_copy(void* dst, const void* src, size_t n) {
    unsigned char* d = static_cast<unsigned char*>(dst);
    const unsigned char* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}

static inline size_t raw_strlen(const char* s) {
    size_t n = 0;
    while (s[n] != '\0') ++n;
    return n;
}

// True when s starts with the exact old URL and continues with anything
// (including nothing). Stops at a NUL before the full prefix -> no OOB read.
static inline bool is_old_url(const char* s) {
    if (s == nullptr || s[0] != 'h') return false;
    for (size_t i = 0; i < kOldUrlLen; ++i) {
        if (s[i] != kOldUrl[i]) return false;
        if (s[i] == '\0') return false;
    }
    return true;
}

static inline bool is_old_host(const char* s) {
    if (s == nullptr || s[0] != 't') return false;
    for (size_t i = 0; i < kOldHostLen; ++i) {
        if (s[i] != kOldHost[i]) return false;
        if (s[i] == '\0') return false;
    }
    return true;
}

// Build "target URL + unchanged suffix" into a stack buffer.
static inline size_t build_rewritten_url(const char* s, char* out, size_t cap) {
    size_t suffix = raw_strlen(s + kOldUrlLen);
    size_t total = kTargetUrlLen + suffix;
    if (total + 1 > cap) return 0;
    raw_copy(out, kTargetUrl, kTargetUrlLen);
    raw_copy(out + kTargetUrlLen, s + kOldUrlLen, suffix);
    out[total] = '\0';
    return total;
}

static inline size_t build_rewritten_host(const char* s, char* out, size_t cap) {
    size_t suffix = raw_strlen(s + kOldHostLen);
    size_t total = kTargetHostLen + suffix;
    if (total + 1 > cap) return 0;
    raw_copy(out, kTargetHost, kTargetHostLen);
    raw_copy(out + kTargetHostLen, s + kOldHostLen, suffix);
    out[total] = '\0';
    return total;
}

static char* raw_strdup(const char* s) {
    size_t n = raw_strlen(s) + 1;
    char* p = static_cast<char*>(malloc(n));
    if (p) raw_copy(p, s, n);
    return p;
}

// ============================================================================
// [6] LAYER A - GENERIC libc STRING INTERCEPTION
//     This is what catches a statically-linked curl whose URL constant is
//     XOR-obfuscated and decoded at runtime: the decoded string must pass
//     through strlen + memcpy before it reaches the internal setopt.
// ============================================================================
static size_t hooked_strlen(const char* s) {
    if (tls_in_hook || !s || s[0] != 'h') {
        return orig_strlen ? orig_strlen(s) : 0;
    }
    if (!is_old_url(s)) return orig_strlen ? orig_strlen(s) : 0;

    // The URL has just been decoded, so its owner is mapped right now: this
    // is the most reliable moment to run the one-shot signature patch.
    patch_parse_throw_by_signature();

    // Target URL is longer; report its length so callers allocate enough.
    size_t total = kTargetUrlLen + raw_strlen(s + kOldUrlLen);
    LOGI("[GLOBAL:strlen] old URL decoded -> reporting %zu bytes", total);
    return total;
}

static void* hooked_memcpy(void* dst, const void* src, size_t n) {
    if (tls_in_hook || !dst || !src || n < kOldUrlLen ||
        (static_cast<const char*>(src))[0] != 'h') {
        return orig_memcpy ? orig_memcpy(dst, src, n) : dst;
    }
    const char* s = static_cast<const char*>(src);
    if (!is_old_url(s)) return orig_memcpy ? orig_memcpy(dst, src, n) : dst;

    ++tls_in_hook;
    char buf[640];
    size_t total = build_rewritten_url(s, buf, sizeof(buf));
    --tls_in_hook;

    if (total == 0) return orig_memcpy ? orig_memcpy(dst, src, n) : dst;

    // Never write past the destination size the caller requested. In the
    // observed path n comes from our strlen hook, so n == total and the
    // complete target URL is copied.
    size_t to_copy = total < n ? total : n;
    raw_copy(dst, buf, to_copy);
    LOGI("[GLOBAL:memcpy] URL bytes rewritten -> %s", buf);
    return dst;
}

static void* hooked_memmove(void* dst, const void* src, size_t n) {
    if (tls_in_hook || !dst || !src || n < kOldUrlLen ||
        (static_cast<const char*>(src))[0] != 'h') {
        return orig_memmove ? orig_memmove(dst, src, n) : dst;
    }
    const char* s = static_cast<const char*>(src);
    if (!is_old_url(s)) return orig_memmove ? orig_memmove(dst, src, n) : dst;

    ++tls_in_hook;
    char buf[640];
    size_t total = build_rewritten_url(s, buf, sizeof(buf));
    --tls_in_hook;

    if (total == 0) return orig_memmove ? orig_memmove(dst, src, n) : dst;
    size_t to_copy = total < n ? total : n;
    raw_copy(dst, buf, to_copy);
    LOGI("[GLOBAL:memmove] URL bytes rewritten -> %s", buf);
    return dst;
}

static char* hooked_strdup(const char* s) {
    if (tls_in_hook || !s || (s[0] != 'h' && s[0] != 't')) {
        return orig_strdup ? orig_strdup(s) : raw_strdup(s);
    }
    if (!is_old_url(s) && !is_old_host(s)) {
        return orig_strdup ? orig_strdup(s) : raw_strdup(s);
    }

    ++tls_in_hook;
    char buf[640];
    size_t total = is_old_url(s) ? build_rewritten_url(s, buf, sizeof(buf))
                                 : build_rewritten_host(s, buf, sizeof(buf));
    --tls_in_hook;

    if (total == 0) return orig_strdup ? orig_strdup(s) : raw_strdup(s);
    char* result = orig_strdup ? orig_strdup(buf) : raw_strdup(buf);
    LOGI("[GLOBAL:strdup] duplicated rewritten string -> %s", buf);
    return result;
}

static char* hooked_strcpy(char* dst, const char* src) {
    if (tls_in_hook || !dst || !src || src[0] != 'h' || !is_old_url(src)) {
        return orig_strcpy ? orig_strcpy(dst, src) : dst;
    }
    ++tls_in_hook;
    char buf[640];
    size_t total = build_rewritten_url(src, buf, sizeof(buf));
    --tls_in_hook;
    if (total == 0) return orig_strcpy ? orig_strcpy(dst, src) : dst;
    raw_copy(dst, buf, total + 1);
    LOGI("[GLOBAL:strcpy] URL rewritten -> %s", buf);
    return dst;
}

static char* hooked_strncpy(char* dst, const char* src, size_t n) {
    if (tls_in_hook || !dst || !src || n == 0 || src[0] != 'h' || !is_old_url(src)) {
        return orig_strncpy ? orig_strncpy(dst, src, n) : dst;
    }
    ++tls_in_hook;
    char buf[640];
    size_t total = build_rewritten_url(src, buf, sizeof(buf));
    --tls_in_hook;
    if (total == 0) return orig_strncpy ? orig_strncpy(dst, src, n) : dst;
    size_t copy_n = total < n ? total : n;
    raw_copy(dst, buf, copy_n);
    if (copy_n < n) memset(dst + copy_n, 0, n - copy_n);
    LOGI("[GLOBAL:strncpy] URL rewritten -> %s", buf);
    return dst;
}

// ============================================================================
// [7] LAYER B - GENERIC DNS INTERCEPTION
// ============================================================================
static int hooked_getaddrinfo(const char* node, const char* service,
                              const struct addrinfo* hints,
                              struct addrinfo** result) {
    if (node && node[0] == 't' && is_old_host(node)) {
        char host[512];
        size_t n = build_rewritten_host(node, host, sizeof(host));
        if (n) {
            LOGI("[GLOBAL:dns] %s -> %s", node, host);
            return orig_getaddrinfo ? orig_getaddrinfo(host, service, hints, result)
                                    : EAI_FAIL;
        }
    }
    return orig_getaddrinfo ? orig_getaddrinfo(node, service, hints, result) : EAI_FAIL;
}

static struct hostent* hooked_gethostbyname(const char* name) {
    if (name && name[0] == 't' && is_old_host(name)) {
        char host[512];
        size_t n = build_rewritten_host(name, host, sizeof(host));
        if (n) {
            LOGI("[GLOBAL:dns] %s -> %s", name, host);
            return orig_gethostbyname ? orig_gethostbyname(host) : nullptr;
        }
    }
    return orig_gethostbyname ? orig_gethostbyname(name) : nullptr;
}

// ============================================================================
// [8] LAYER C - GENERIC EXPORTED-cURL HOOKS (any handle, any library)
// ============================================================================
static void* rewrite_curl_value(void* handle, int option, void* value) {
    if (option == 10002 /* CURLOPT_URL */ && value != nullptr) {
        const char* url = static_cast<const char*>(value);
        if (url[0] == 'h' && is_old_url(url)) {
            char buf[640];
            size_t n = build_rewritten_url(url, buf, sizeof(buf));
            if (n) {
                char* dup = orig_strdup ? orig_strdup(buf) : raw_strdup(buf);
                track_string(handle, dup);
                LOGI("[GLOBAL:curl] CURLOPT_URL -> %s", buf);
                return dup;
            }
        }
    }
    // TLS verification bypass for the redirected host.
    if (option == 64 || option == 81 || option == 232) return nullptr;   // peer/host/status
    if (option == 10065 || option == 10097) return nullptr;              // CAINFO/CAPATH
    return value;
}

static void* hooked_curl_easy_setopt(void* handle, int option, ...) {
    va_list ap;
    va_start(ap, option);
    void* value = va_arg(ap, void*);
    va_end(ap);
    value = rewrite_curl_value(handle, option, value);
    return orig_curl_easy_setopt ? orig_curl_easy_setopt(handle, option, value) : nullptr;
}

static void* hooked_curl_easy_init() {
    return orig_curl_easy_init ? orig_curl_easy_init() : nullptr;
}

static void* hooked_curl_easy_perform(void* handle) {
    return orig_curl_easy_perform ? orig_curl_easy_perform(handle) : nullptr;
}

static void hooked_curl_easy_cleanup(void* handle) {
    if (orig_curl_easy_cleanup) orig_curl_easy_cleanup(handle);
    free_owner_strings(handle);
}

static int hooked_curl_url_set(void* u, int part, const char* value, unsigned int flags) {
    if (value && value[0] == 'h' && part == 1 /* CURLUPART_URL */ && is_old_url(value)) {
        char buf[640];
        size_t n = build_rewritten_url(value, buf, sizeof(buf));
        if (n) {
            LOGI("[GLOBAL:curl] curl_url_set -> %s", buf);
            return orig_curl_url_set ? orig_curl_url_set(u, part, buf, flags) : 0;
        }
    }
    return orig_curl_url_set ? orig_curl_url_set(u, part, value, flags) : 0;
}

static void hook_curl_symbols(void* handle, const char* origin) {
    if (!handle) return;
    void* setopt  = dlsym(handle, "curl_easy_setopt");
    void* init    = dlsym(handle, "curl_easy_init");
    void* perform = dlsym(handle, "curl_easy_perform");
    void* cleanup = dlsym(handle, "curl_easy_cleanup");
    void* urlset  = dlsym(handle, "curl_url_set");

    if (!setopt && !init && !perform && !cleanup && !urlset) return;

    LOGI("[GLOBAL:curl] exported curl symbols found in %s", origin);
    if (setopt)  unified_hook(setopt, reinterpret_cast<void*>(hooked_curl_easy_setopt),
                              reinterpret_cast<void**>(&orig_curl_easy_setopt), "curl_easy_setopt");
    if (init)    unified_hook(init, reinterpret_cast<void*>(hooked_curl_easy_init),
                              reinterpret_cast<void**>(&orig_curl_easy_init), "curl_easy_init");
    if (perform) unified_hook(perform, reinterpret_cast<void*>(hooked_curl_easy_perform),
                              reinterpret_cast<void**>(&orig_curl_easy_perform), "curl_easy_perform");
    if (cleanup) unified_hook(cleanup, reinterpret_cast<void*>(hooked_curl_easy_cleanup),
                              reinterpret_cast<void**>(&orig_curl_easy_cleanup), "curl_easy_cleanup");
    if (urlset)  unified_hook(urlset, reinterpret_cast<void*>(hooked_curl_url_set),
                              reinterpret_cast<void**>(&orig_curl_url_set), "curl_url_set");
}

// ============================================================================
// [9] LAYER D - GENERIC SIGNATURE PATCH FOR THE parse_error THROW BRANCH
//     No library name. No RVA. Only an instruction byte pattern.
// ============================================================================
#if defined(__aarch64__)
// nlohmann::parse_error.101 throw decision (architecture-independent bytes):
//   3900a269  strb w9, [x19,#0x28]
//   08070034  cbz  w8, <graceful cleanup +0xe0>
//   52800500  mov  w0, #0x28
// The first word (orr w9,wzr,#1) is included to make the 16-byte signature
// unique across the whole executable mapping set.
static const unsigned char kThrowSignature[16] = {
    0xe9, 0x03, 0x00, 0x32,   // orr  w9, wzr, #1
    0x69, 0xa2, 0x00, 0x39,   // strb w9, [x19, #0x28]
    0x08, 0x07, 0x00, 0x34,   // cbz  w8, +0xe0     <-- patched word at +12
    0x00, 0x05, 0x80, 0x52    // mov  w0, #0x28
};
static const unsigned char kThrowPatch[4] = {
    0x38, 0x00, 0x00, 0x14    // b +0xe0  (same graceful cleanup target)
};
#endif

static std::atomic<bool> g_throw_patched(false);
static std::atomic<int>  g_scan_attempts(0);

static void patch_parse_throw_by_signature() {
#if defined(__aarch64__)
    if (g_throw_patched.load()) return;
    if (g_scan_attempts.fetch_add(1) >= 48) return; // bounded early-startup work

    FILE* maps = fopen("/proc/self/maps", "re");
    if (!maps) return;
    int mem_fd = open("/proc/self/mem", O_RDWR);
    if (mem_fd < 0) { fclose(maps); return; }

    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), maps)) {
        unsigned long start = 0, end = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) != 3) continue;
        if (perms[0] != 'r' || perms[2] != 'x') continue; // executable mappings only
        if (end <= start) continue;

        unsigned long addr = start;
        while (addr + sizeof(kThrowSignature) <= end) {
            size_t want = end - addr;
            if (want > 8192) want = 8192;
            unsigned char buf[8192];
            ssize_t got = pread(mem_fd, buf, want, static_cast<off_t>(addr));
            if (got <= 0) { addr += want; continue; }

            for (size_t i = 0; i + sizeof(kThrowSignature) <= static_cast<size_t>(got); ++i) {
                if (memcmp(buf + i, kThrowSignature, sizeof(kThrowSignature)) != 0) continue;

                off_t where = static_cast<off_t>(addr + i + 12);
                if (pwrite(mem_fd, kThrowPatch, sizeof(kThrowPatch), where) !=
                    static_cast<ssize_t>(sizeof(kThrowPatch))) {
                    continue;
                }
                unsigned char check[4];
                if (pread(mem_fd, check, 4, where) == 4 &&
                    memcmp(check, kThrowPatch, 4) == 0) {
                    LOGI("[GLOBAL:patch] parse_error throw neutralized at %p",
                         reinterpret_cast<void*>(static_cast<uintptr_t>(where)));
                    found = true;
                    break;
                }
            }
            if (found) break;
            // 15-byte overlap so a signature straddling two reads is not missed.
            addr += (static_cast<size_t>(got) > 15)
                        ? static_cast<size_t>(got) - 15
                        : 1;
        }
        if (found) break;
    }

    close(mem_fd);
    fclose(maps);
    if (found) g_throw_patched.store(true);
#endif
}

// ============================================================================
// [10] LAYER E - GENERIC LOADER / THREAD INTERCEPTION
//      No target-library list: every dlopen is inspected for exported curl
//      symbols, and every new thread triggers one bounded signature scan.
// ============================================================================
static void* hooked_dlopen(const char* filename, int flags) {
    void* handle = orig_dlopen ? orig_dlopen(filename, flags) : nullptr;
    if (handle) {
        hook_curl_symbols(handle, filename ? filename : "(dlopen)");
        patch_parse_throw_by_signature();
    }
    return handle;
}

static void* hooked_android_dlopen_ext(const char* filename, int flags, const void* ext) {
    void* handle = orig_android_dlopen_ext
                       ? orig_android_dlopen_ext(filename, flags, ext)
                       : nullptr;
    if (handle) {
        hook_curl_symbols(handle, filename ? filename : "(dlopen_ext)");
        patch_parse_throw_by_signature();
    }
    return handle;
}

static int hooked_pthread_create(pthread_t* thread, const pthread_attr_t* attr,
                                 void* (*start)(void*), void* arg) {
    if (!g_throw_patched.load()) patch_parse_throw_by_signature();
    return orig_pthread_create ? orig_pthread_create(thread, attr, start, arg) : -1;
}

static void install_loader_hooks() {
    void* p = dlsym(RTLD_DEFAULT, "dlopen");
    if (p) unified_hook(p, reinterpret_cast<void*>(hooked_dlopen),
                        reinterpret_cast<void**>(&orig_dlopen), "dlopen");

    p = dlsym(RTLD_DEFAULT, "android_dlopen_ext");
    if (p) unified_hook(p, reinterpret_cast<void*>(hooked_android_dlopen_ext),
                        reinterpret_cast<void**>(&orig_android_dlopen_ext), "android_dlopen_ext");

    p = dlsym(RTLD_DEFAULT, "pthread_create");
    if (p) unified_hook(p, reinterpret_cast<void*>(hooked_pthread_create),
                        reinterpret_cast<void**>(&orig_pthread_create), "pthread_create");
}

// ============================================================================
// [11] LIGHT BACKGROUND MONITOR
//      Deliberately does NOT scan a /proc/self/maps snapshot for URL bytes:
//      that used to read a segment after an anti-cheat library was unloaded
//      and caused SIGSEGV. Only safe, bounded operations live here.
// ============================================================================
static void* monitor_thread(void*) {
    for (int i = 0; i < 12 && !g_throw_patched.load(); ++i) {
        usleep(200 * 1000);
        patch_parse_throw_by_signature();
    }
    return nullptr;
}

// ============================================================================
// [12] INITIALIZATION (JNI_OnLoad only - no ELF constructor)
// ============================================================================
static void init_engine() {
    static std::atomic<bool> started(false);
    if (started.exchange(true)) return;

    LOGI("========================================================");
    LOGI(" PARALLAX GLOBAL URL ENGINE - FINAL / ULTRA");
    LOGI(" target: %s", kTargetUrl);
    LOGI("========================================================");

    // 1. Loader hooks first: catch libraries loaded after us and the auth
    //    thread creation, both of which are earlier than any watcher poll.
    install_loader_hooks();

    // 2. Export curl hooks from whatever is already loaded (global scope).
    hook_curl_symbols(RTLD_DEFAULT, "RTLD_DEFAULT");

    // 3. Generic libc string + DNS hooks. These are the primary redirect
    //    path for statically-linked/obfuscated URLs.
    void* p = nullptr;
    if ((p = dlsym(RTLD_DEFAULT, "strlen")))
        unified_hook(p, reinterpret_cast<void*>(hooked_strlen),
                     reinterpret_cast<void**>(&orig_strlen), "strlen");
    if ((p = dlsym(RTLD_DEFAULT, "memcpy")))
        unified_hook(p, reinterpret_cast<void*>(hooked_memcpy),
                     reinterpret_cast<void**>(&orig_memcpy), "memcpy");
    if ((p = dlsym(RTLD_DEFAULT, "memmove")))
        unified_hook(p, reinterpret_cast<void*>(hooked_memmove),
                     reinterpret_cast<void**>(&orig_memmove), "memmove");
    if ((p = dlsym(RTLD_DEFAULT, "strdup")))
        unified_hook(p, reinterpret_cast<void*>(hooked_strdup),
                     reinterpret_cast<void**>(&orig_strdup), "strdup");
    if ((p = dlsym(RTLD_DEFAULT, "strcpy")))
        unified_hook(p, reinterpret_cast<void*>(hooked_strcpy),
                     reinterpret_cast<void**>(&orig_strcpy), "strcpy");
    if ((p = dlsym(RTLD_DEFAULT, "strncpy")))
        unified_hook(p, reinterpret_cast<void*>(hooked_strncpy),
                     reinterpret_cast<void**>(&orig_strncpy), "strncpy");
    if ((p = dlsym(RTLD_DEFAULT, "getaddrinfo")))
        unified_hook(p, reinterpret_cast<void*>(hooked_getaddrinfo),
                     reinterpret_cast<void**>(&orig_getaddrinfo), "getaddrinfo");
    if ((p = dlsym(RTLD_DEFAULT, "gethostbyname")))
        unified_hook(p, reinterpret_cast<void*>(hooked_gethostbyname),
                     reinterpret_cast<void**>(&orig_gethostbyname), "gethostbyname");

    // 4. First signature pass for anything already mapped.
    patch_parse_throw_by_signature();

    // 5. Short bounded monitor for libraries mapped slightly later.
    pthread_t tid;
    if (pthread_create(&tid, nullptr, monitor_thread, nullptr) == 0) {
        pthread_detach(tid);
    }
}

// ============================================================================
// [13] JNI ENTRY POINTS
// ============================================================================
// The app resolves this method on the library occupying the libPHOENIX.so
// slot. Keep the shim so no "No implementation found" error is raised.
extern "C" JNIEXPORT void JNICALL
Java_com_pandora_core_AppFactory_initRedirect(JNIEnv* env, jclass clazz,
                                              jstring one, jstring two) {
    (void)clazz;
    if (env != nullptr) {
        const char* s1 = one ? env->GetStringUTFChars(one, nullptr) : nullptr;
        const char* s2 = two ? env->GetStringUTFChars(two, nullptr) : nullptr;
        LOGI("[JNI:initRedirect] '%s' | '%s'", s1 ? s1 : "(null)", s2 ? s2 : "(null)");
        if (s1) env->ReleaseStringUTFChars(one, s1);
        if (s2) env->ReleaseStringUTFChars(two, s2);
    }
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)vm; (void)reserved;
    LOGI("[JNI] JNI_OnLoad - installing global engine");
    init_engine();
    return JNI_VERSION_1_6;
}
