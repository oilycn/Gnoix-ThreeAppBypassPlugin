//
//  xpaci.m
//  lara
//
//  Created by ruter on 13.04.26.
//

#include <stdbool.h>
#include <sys/sysctl.h>
#include <mach/machine.h>
#import "krw_bridge.h"
#include "offsets_profile.h"

static bool ispac(void) {
    cpu_subtype_t cpusubtype = 0;
    size_t sz = sizeof(cpusubtype);

    if (sysctlbyname("hw.cpusubtype", &cpusubtype, &sz, NULL, 0) != 0) {
        return false;
    }

    return (cpusubtype == CPU_SUBTYPE_ARM64E);
}

static bool gispac(void) {
    static bool checked = false;
    static bool result = false;
    
    if (!checked) {
        result = ispac();
        checked = true;
    }
    return result;
}

static uint64_t xpaci(uint64_t a) {
    // 避免 arm64e 专属 XPACI 指令：直接按 profile VA 宽度剥离 PAC、保留 MTE tag。
    return lara_profile_preserve_ptr(a);
}
