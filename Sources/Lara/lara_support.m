//
//  lara_support.m
//  ThreeAppBypassPlugin
//
//  lara-f2 精简兼容层：
//  - 把插件框架内的资源目录暴露给 libkrw
//  - 把 libkrw 日志转发给 Swift 插件日志
//  - 提供最小 ds_* 桥接（只走 libkrw，不启用 RemoteCall/VFS 等额外攻击面）
//

#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>
#include "krw_bridge.h"
#include "libkrw.h"
#include "offsets.h"
#include "offsets_profile.h"
#include "lara_utils.h"

// MARK: - Resource bundle + native log hook

NSBundle *lara_resource_bundle(void) {
    Class cls = NSClassFromString(@"GnoixThreeAppBypassPlugin");
    if (cls) {
        NSBundle *b = [NSBundle bundleForClass:cls];
        if (b) return b;
    }
    return [NSBundle mainBundle];
}

typedef void (*lara_native_log_callback_t)(const char *message);
static lara_native_log_callback_t gNativeLogCallback = NULL;

void lara_set_native_log_callback(lara_native_log_callback_t cb) {
    gNativeLogCallback = cb;
}

void lara_native_log_write(const char *msg) {
    if (msg && gNativeLogCallback) gNativeLogCallback(msg);
}

// MARK: - Profile-derived globals (equivalent to lara offsets_init)

void lara_prepare_profile_globals(void) {
    uint32_t bits = lara_profile_va_bits();
    smr_base = 2;
    t1sz_boot = (bits > 0 && bits < 64) ? (64 - bits) : 0;
    if (bits == 42) {
        VM_MIN_KERNEL_ADDRESS = 0xfffffe0000000000ULL;
        VM_MAX_KERNEL_ADDRESS = 0xfffffe8000000000ULL;
    } else {
        VM_MIN_KERNEL_ADDRESS = 0xffffffdc00000000ULL;
        VM_MAX_KERNEL_ADDRESS = 0xfffffff000000000ULL;
    }
    if (t1sz_boot == 0 || t1sz_boot >= 64) {
        pac_mask = 0;
    } else {
        pac_mask = ~((1ULL << (64 - t1sz_boot)) - 1ULL);
    }
}

// MARK: - Minimal ds_* bridge over libkrw

static bool g_ds_ready = false;
static ds_log_callback_t g_ds_log_callback = NULL;
static ds_progress_callback_t g_ds_progress_callback = NULL;
static ds_status_callback_t g_ds_status_callback = NULL;
static double g_ds_max_progress = 0.0;

int control_socket = -1;
int rw_socket = -1;
uint64_t kernel_base = 0;
uint64_t kernel_slide = 0;

void ds_set_log_callback(ds_log_callback_t callback) { g_ds_log_callback = callback; }
void ds_set_progress_callback(ds_progress_callback_t callback) { g_ds_progress_callback = callback; }
void ds_set_status_callback(ds_status_callback_t callback) { g_ds_status_callback = callback; }

static void ds_emit_status(const char *status) {
    if (status && g_ds_status_callback) g_ds_status_callback(status);
    if (status && g_ds_log_callback) g_ds_log_callback(status);
}

static void ds_emit_progress(double p) {
    if (p < 0.0) p = 0.0;
    if (p > 0.99) p = 0.99;
    if (p < g_ds_max_progress) return;
    g_ds_max_progress = p;
    if (g_ds_progress_callback) g_ds_progress_callback(p);
}

static void ds_krw_progress(double p, const char *status) {
    ds_emit_progress(p);
    if (status) ds_emit_status(status);
}

int ds_run(void) {
    g_ds_ready = false;
    krw_clear_cancel();
    g_ds_max_progress = 0.0;
    ds_emit_progress(0.0);
    if (!lara_profile_ready()) {
        ds_emit_status("当前设备/系统版本没有可用的签名 Profile");
        return -2;
    }
    lara_prepare_profile_globals();
    ds_emit_status("正在初始化内核访问...");
    krw_set_progress_callback(ds_krw_progress);
    krw_set_verbose(1);
    krw_set_auto_unload(1);
    int result = -1;
    const int maxAttempts = 3;
    for (int attempt = 1; attempt <= maxAttempts; attempt++) {
        if (krw_cancel_requested()) { result = -99; break; }
        if (attempt > 1) {
            useconds_t backoff = (useconds_t)(1000000 + (attempt - 2) * 1000000);
            ds_emit_status("初始化失败，正在重试...");
            krw_fini();
            useconds_t slept = 0;
            while (slept < backoff && !krw_cancel_requested()) {
                useconds_t step = backoff - slept;
                if (step > 100000) step = 100000;
                usleep(step);
                slept += step;
            }
            if (krw_cancel_requested()) { result = -99; break; }
        }
        result = krw_init();
        if (result == 0) break;
        if (result == -99) break;
        if (result == -12 || result == -13 || result == -14 || result == -15 ||
            result == -2 || result == -3 || result == -6) break;
    }
    if (result == 0 && krw_cancel_requested()) {
        krw_fini();
        result = -99;
    }
    if (result != 0) {
        if (result == -99) ds_emit_status("已取消");
        else if (result == -13) ds_emit_status("当前系统没有可用的 KASLR leak 触发条件");
        else if (result == -14) ds_emit_status("MTE 设备需要 socket carrier，但初始化失败");
        else if (result == -15) ds_emit_status("Profile/模板校验失败");
        else if (result == -12) ds_emit_status("KASLR leak 不可用");
        else if (result == -7) ds_emit_status("KASLR slide 定位失败");
        else ds_emit_status("内核访问初始化失败");
        ds_emit_progress(0.99);
        return result;
    }
    const krw_ctx_t *ctx = krw_ctx();
    kernel_base = ctx->kernel_base;
    kernel_slide = ctx->slide;
    control_socket = -1;
    rw_socket = -1;
    g_ds_ready = true;
    ds_emit_progress(0.95);
    if (getenv("GNOIX_THREEAPP_SELFTEST") != NULL) {
        ds_emit_status("正在诊断内核读写...");
        (void)krw_selftest();
    }
    ds_emit_progress(0.99);
    ds_emit_status("内核读写已就绪");
    return 0;
}

void ds_request_cancel(void) { krw_request_cancel(); }

void ds_fini(void) {
    g_ds_ready = false;
    krw_fini();
}

bool ds_is_ready(void) { return g_ds_ready && krw_ctx()->ready; }
int ds_krw_load_count(void) { return krw_load_count(); }
int ds_hw_mte_enabled(void) { return krw_hw_mte_enabled(); }
int ds_mte_carrier_only(void) { return krw_mte_carrier_only(); }
int ds_mte_degraded_mode(void) { return krw_mte_degraded_mode(); }
void ds_suspend_carrier(void) { krw_suspend_carrier(); }
int ds_resume_carrier(void) { return krw_resume_carrier(); }
void lara_flush_cfprefsd(void) {}
void lara_flush_font_caches(void) {}
bool ds_supports_kcall(void) { return false; }
bool ds_isvalid(uint64_t addr) { return lara_profile_is_kptr(addr); }
bool ds_is_mapped(uint64_t address) { return krw_is_mapped(address); }
void ds_dump_state(void) {}
void ds_smartio_probe(void) {}
void ds_vfs_probe(void) {}
int ds_test_vfs_listdir(const char *path) { (void)path; return -1; }
int ds_test_decrypt_self(void) { return -1; }
int ds_test_decrypt_synth(void) { return -1; }

uint64_t ds_kread64(uint64_t address) {
    uint64_t v = 0;
    if (kread64(address, &v) != 0) return 0;
    return v;
}

bool ds_kread64_checked(uint64_t address, uint64_t *out) {
    return out && kread64(address, out) == 0;
}

uint32_t ds_kread32(uint64_t address) {
    uint32_t v = 0;
    if (kread32(address, &v) != 0) return 0;
    return v;
}

uint16_t ds_kread16(uint64_t address) {
    uint16_t v = 0;
    if (kread16(address, &v) != 0) return 0;
    return v;
}

uint8_t ds_kread8(uint64_t address) {
    uint8_t v = 0;
    if (kread8(address, &v) != 0) return 0;
    return v;
}

void ds_kwrite64(uint64_t address, uint64_t value) { (void)kwrite64(address, value); }
bool ds_kwrite64_checked(uint64_t address, uint64_t value) { return kwrite64(address, value) == 0; }
bool ds_kwrite64_exact(uint64_t address, uint64_t value) { return kwrite64_exact(address, value) == 0; }
bool ds_kwrite32_checked(uint64_t address, uint32_t value) { return kwrite32(address, value) == 0; }
bool ds_kwrite16_checked(uint64_t address, uint16_t value) { return kwrite16(address, value) == 0; }
void ds_kwrite32_exact(uint64_t address, uint32_t value) { (void)kwrite32_exact(address, value); }
void ds_kwrite32(uint64_t address, uint32_t value) { (void)kwrite32(address, value); }
void ds_kwrite16(uint64_t address, uint16_t value) { (void)kwrite16(address, value); }
void ds_kwrite8(uint64_t address, uint8_t value) { (void)kwrite8(address, value); }

void ds_kread(uint64_t address, void *buffer, uint64_t size) {
    if (buffer && size) (void)kread_buf(address, buffer, (size_t)size);
}

void ds_kwrite(uint64_t address, void *buffer, uint64_t size) {
    if (buffer && size) (void)kwrite_buf(address, buffer, (size_t)size);
}

void ds_kreadbuf(uint64_t address, void *buffer, uint64_t size) { ds_kread(address, buffer, size); }
void ds_kwritebuf(uint64_t address, const void *buffer, uint64_t size) {
    if (buffer && size) (void)kwrite_buf(address, buffer, (size_t)size);
}

void ds_kwritezoneelement(uint64_t dst, const void *src, uint64_t len) {
    if (src && len) (void)kwrite_buf(dst, src, (size_t)len);
}

void ds_khexdump(uint64_t addr, size_t size) { (void)addr; (void)size; }

uint64_t ds_kreadptr(uint64_t va) {
    uint64_t v = 0;
    if (kread64(va, &v) != 0) return 0;
    return lara_profile_preserve_ptr(v);
}

uint64_t ds_kreadsmrptr(uint64_t va) { return ds_kreadptr(va); }

uint64_t ds_kallocarrdec(uint64_t ptr) {
    // libkrw 内部已按当前 profile 解析指针；这里只做 canonicalize。
    return lara_profile_preserve_ptr(ptr);
}

uint64_t ds_get_kernel_base(void) { return kernel_base ? kernel_base : krw_ctx()->kernel_base; }
uint64_t ds_get_kernel_slide(void) { return kernel_slide ? kernel_slide : krw_ctx()->slide; }
uint64_t ds_get_pcbinfo(void) { return 0; }
uint64_t ds_get_rw_socket_pcb(void) { return 0; }
uint64_t ds_get_our_proc(void) { return (g_ds_ready || krw_ctx()->ready) ? krw_ctx()->proc : 0; }
uint64_t ds_get_our_task(void) { return (g_ds_ready || krw_ctx()->ready) ? krw_ctx()->task : 0; }

// MARK: - utils.h minimal subset

uint64_t ourproc(void) { return ds_get_our_proc(); }

bool islcruntime(void) {
    static int cached = -1;
    if (cached != -1) return cached == 1;
    NSString *appInfoPath = [[NSBundle mainBundle] pathForResource:@"LCAppInfo" ofType:@"plist"];
    cached = appInfoPath != nil ? 1 : 0;
    return cached == 1;
}

// 仅 sbx_elevate / sbx_gettoken 等未使用路径需要；精简版不启用这些路径。
uint64_t procbyname(const char *procname) { (void)procname; return 0; }
uint64_t procbypid(pid_t targetpid) { (void)targetpid; return 0; }
