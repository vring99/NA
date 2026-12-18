#include <cstdio>
#include <fstream>
#include <sched.h>
#include <grp.h>
#include <sys/wait.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include "runtime/cpu-sysfs-view.hpp"

/** Read a small real CPU leaf before and after a namespace-private transaction. */
std::string read_original() {
    std::ifstream input("/sys/devices/system/cpu/cpu7/cpufreq/cpuinfo_max_freq");
    return std::string(std::istreambuf_iterator<char>(input),std::istreambuf_iterator<char>());
}

/** Validate a snapshot in a new namespace and dropped-UID child, then verify the original tree is restored. */
int main(int argc, char **argv) {
    if (argc != 2 || getuid() != 0) return 2;
    std::ifstream input(argv[1]); nlohmann::ordered_json payload; input >> payload;
    auto config=payload["config"];
    config["targets"]=nlohmann::ordered_json::array({{{"package","test.cpu.snapshot"},{"profile","huawei_vyg_al00_meta80_android16"},{"user",0}}});
    const auto profile=nativeprofile::select_profile(config.dump(),"test.cpu.snapshot",0,"17");
    if (profile.cpu_sysfs.empty()) return 3;
    const auto original=read_original();
    struct stat before{},after{};
    if (stat("/proc/self/ns/mnt",&before) || unshare(CLONE_NEWNS) || stat("/proc/self/ns/mnt",&after) || before.st_ino==after.st_ino) { perror("isolated_namespace"); return 4; }
    if (mount(nullptr,"/",nullptr,MS_REC|MS_PRIVATE,nullptr)) { perror("private_propagation"); return 5; }
    int result=0;
    {
        nativeprofile::CpuSysfsView tree(profile,getpid());
        if (!tree.begin()) { perror("begin"); return 6; }
        if (!nativeprofile::build_cpu_sysfs_tree(profile.cpu_sysfs,tree)) { perror("build"); return 7; }
        if (!tree.publish()) { perror("publish"); return 8; }
        const pid_t child=fork();
        if (child < 0) return 9;
        if (!child) {
            if (setgroups(0,nullptr) || setgid(20112) || setuid(20112)) _exit(10);
            const bool verified=nativeprofile::verify_cpu_sysfs(profile);
            _exit(verified?0:11);
        }
        int status=0;
        if (waitpid(child,&status,0)!=child || !WIFEXITED(status) || WEXITSTATUS(status)) result=12;
        printf("dropped_uid_snapshot=%s nodes=%zu missing=%zu namespace_changed=1 child_status=%d\n",result?"FAIL":"PASS",profile.cpu_sysfs.size(),profile.cpu_sysfs_missing.size(),status);
        // Deliberately do not accept: exercise the same cleanup used after a rejected startup.
    }
    const bool restored=read_original()==original;
    printf("rollback_original_cpu=%s original_max_freq=%s",restored?"PASS":"FAIL",original.c_str());
    return result?result:restored?0:13;
}
