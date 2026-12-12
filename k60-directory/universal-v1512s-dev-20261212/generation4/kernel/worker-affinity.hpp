#pragma once
#include <array>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cerrno>
#include <sched.h>

/** Select higher-capacity CPUs only within the inherited mask; missing or uniform data makes no change. */
inline bool startup_capacity_mask(const cpu_set_t &allowed, const std::array<unsigned, CPU_SETSIZE> &capacity,
                                  cpu_set_t &selected) {
    CPU_ZERO(&selected);
    unsigned minimum = UINT_MAX, maximum = 0;
    for (unsigned cpu = 0; cpu < CPU_SETSIZE; ++cpu) if (CPU_ISSET(cpu, &allowed)) {
        if (!capacity[cpu]) return false;
        if (capacity[cpu] < minimum) minimum = capacity[cpu];
        if (capacity[cpu] > maximum) maximum = capacity[cpu];
    }
    if (!maximum || minimum == maximum) return false;
    const unsigned threshold = minimum + (maximum - minimum + 1) / 2;
    for (unsigned cpu = 0; cpu < CPU_SETSIZE; ++cpu)
        if (CPU_ISSET(cpu, &allowed) && capacity[cpu] >= threshold) CPU_SET(cpu, &selected);
    return true;
}

/** Prefer available capacity only on this owned NA worker/service thread; global and application masks are untouched. */
inline int apply_startup_worker_affinity() {
    cpu_set_t allowed, selected;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed)) return -errno;
    std::array<unsigned, CPU_SETSIZE> capacity{};
    for (unsigned cpu = 0; cpu < CPU_SETSIZE; ++cpu) if (CPU_ISSET(cpu, &allowed)) {
        char path[96], value[32];
        snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%u/cpu_capacity", cpu);
        FILE *file = fopen(path, "re");
        if (!file) return 0;
        const bool read = fgets(value, sizeof(value), file) != nullptr;
        fclose(file);
        if (!read || value[0] < '1' || value[0] > '9') return 0;
        errno = 0;
        char *end = nullptr;
        const auto parsed = strtoul(value, &end, 10);
        if (errno || !end || end == value || !parsed || parsed > UINT_MAX) return 0;
        while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') ++end;
        if (*end) return 0;
        capacity[cpu] = static_cast<unsigned>(parsed);
    }
    if (!startup_capacity_mask(allowed, capacity, selected)) return 0;
    if (sched_setaffinity(0, sizeof(selected), &selected)) return -errno;
    return 1;
}
