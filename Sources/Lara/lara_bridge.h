//
//  lara_bridge.h
//  ThreeAppBypassPlugin
//

#ifndef lara_bridge_h
#define lara_bridge_h

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include "libkrw.h"
#include "offsets_profile.h"

typedef void (*lara_native_log_callback_t)(const char *message);
typedef void (*ds_log_callback_t)(const char *message);
typedef void (*ds_progress_callback_t)(double progress);
typedef void (*ds_status_callback_t)(const char *status);

#ifdef __cplusplus
extern "C" {
#endif

// 兼容层
void lara_prepare_profile_globals(void);
void lara_set_native_log_callback(lara_native_log_callback_t cb);
void ds_set_log_callback(ds_log_callback_t callback);
void ds_set_progress_callback(ds_progress_callback_t callback);
void ds_set_status_callback(ds_status_callback_t callback);
int ds_run(void);
void ds_request_cancel(void);
void ds_fini(void);
bool ds_is_ready(void);
uint64_t ds_get_our_proc(void);
int ds_hw_mte_enabled(void);
int ds_mte_carrier_only(void);
int ds_mte_degraded_mode(void);
bool ds_kread64_checked(uint64_t address, uint64_t *out);
uint64_t ds_kread64(uint64_t address);
uint32_t ds_kread32(uint64_t address);
void ds_kwrite64(uint64_t address, uint64_t value);
void ds_kwrite32(uint64_t address, uint32_t value);

// 沙盒逃逸 + APFS ownership
int sbx_escape(uint64_t self_proc);
int sbx_restore_escape(void);
int sbx_widen_active_extension(void);
int sbx_issue_path_token(const char *path, const char *cls, int64_t *handleOut);
void sbx_setlogcallback(ds_log_callback_t callback);
int apfs_own(const char *filename, uid_t uid, gid_t gid);
int apfs_mod(const char *filename, mode_t mode);
int apfs_get_flags(const char *filename, uint32_t *out_flags);
int apfs_set_flags(const char *filename, uint32_t flags);

// Profile 查询/加载
const char *lara_profile_current_machine(void);
const char *lara_profile_current_build(void);
const char *lara_profile_current_kernel_uuid(void);
const char *lara_profile_cached_path(const char *machine, const char *build);
const char *lara_profile_cache_dir(void);
bool lara_profile_init(const char *machine, const char *build);
bool lara_profile_ready(void);
const char *lara_profile_invariants_error(void);
bool lara_profile_verify_signed_bytes(const uint8_t *bytes, size_t len,
                                      const char *machine, const char *build,
                                      bool apply, char *err, size_t errsz);
bool lara_profile_load_cached_signed(const char *machine, const char *build,
                                     bool apply, char *err, size_t errsz);

#ifdef __cplusplus
}
#endif

#endif /* lara_bridge_h */
