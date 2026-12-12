/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdio.h>
#include <string.h>
#include "cpu-path.h"
static unsigned checks, failures;

/** Assert exact routing decisions and path bytes, including failure at the CPU boundary. */
static void check(int condition, const char *name)
{
    ++checks;
    if (!condition) { ++failures; fprintf(stderr, "FAIL %s\n", name); }
}

/** Exercise the exact path normalizer used before the actual kernel open, without creating a filesystem or target process. */
int main(void)
{
    struct guarded { char before[8], path[129], after[8]; } buffer;
    char long_name[131];
    memset(&buffer, 0x5a, sizeof(buffer));
    check(na_cpu_path_absolute(NA_CPU_PATH_ROOT, buffer.path) && !buffer.path[0], "CPU root directory");
    check(na_cpu_path_absolute(NA_CPU_PATH_ROOT "/cpu0/cpufreq/scaling_cur_freq", buffer.path) &&
          !strcmp(buffer.path, "cpu0/cpufreq/scaling_cur_freq"), "absolute requested CPU spelling");
    check(!na_cpu_path_absolute(NA_CPU_PATH_ROOT "x/online", buffer.path), "prefix boundary");
    check(na_cpu_path_append("cpu4/cpufreq", "scaling_cur_freq", buffer.path) &&
          !strcmp(buffer.path, "cpu4/cpufreq/scaling_cur_freq"), "relative alias spelling");
    check(na_cpu_path_append("cpu0/topology", "../online", buffer.path) &&
          !strcmp(buffer.path, "cpu0/online"), "parent within CPU root");
    check(!na_cpu_path_append("cpu0", "../../outside", buffer.path), "escape delegates to original lookup");
    check(na_cpu_path_append("cpu0", "./topology//core_id", buffer.path) &&
          !strcmp(buffer.path, "cpu0/topology/core_id"), "canonical relative components");
    check(na_cpu_path_record("cpu0/cpufreq/scaling_cur_freq"), "canonical record");
    check(!na_cpu_path_record("cpu0//online") && !na_cpu_path_record("cpu0/../online") &&
          !na_cpu_path_record("cpu0/") && !na_cpu_path_record("/online") && !na_cpu_path_record(""), "ambiguous records rejected");
    memset(long_name, 'a', sizeof(long_name)); long_name[128] = 0;
    check(na_cpu_path_record(long_name), "exact maximum record");
    long_name[128] = 'a'; long_name[129] = 0;
    check(!na_cpu_path_record(long_name), "oversized record rejected");
    check(!na_cpu_path_append("cpu0", long_name, buffer.path), "combined path bounded");
    check(!memcmp(buffer.before, "ZZZZZZZZ", 8) && !memcmp(buffer.after, "ZZZZZZZZ", 8), "output guards preserved");
    printf("cpu_path_checks=%u failures=%u scope=actual-kernel-path-helper\n", checks, failures);
    return failures ? 1 : 0;
}
