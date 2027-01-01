//
//  sbx.h
//  lara
//
//  Created by ruter on 05.04.26.
//

#ifndef sbx_h
#define sbx_h

#include <stdint.h>

int sbx_escape(uint64_t self_proc);
int sbx_restore_escape(void);
int sbx_widen_active_extension(void);
int sbx_issue_path_token(const char *path, const char *cls, int64_t *handleOut); // 还原 ext path/datalen 等改写，会话结束调用
void sbx_setlogcallback(void (*callback)(const char *message));
uint64_t sbx_gettoken(pid_t pid);
char *sbx_copytoken(pid_t pid);
char *sbx_issue_token(const char *extension_class, const char *path);
void sbx_freestr(char *s);
int sbx_elevate(void);

#endif /* sbx_h */
