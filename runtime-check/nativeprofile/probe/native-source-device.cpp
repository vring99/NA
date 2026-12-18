#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstddef>
#include <fcntl.h>
#include <sched.h>
#include <string>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/** Read one pinned temporary file as an app UID, without interpreting this as ART/Zygisk success. */
bool inspect(int fd, const char *stage, long expected_size) {
    fflush(stdout);
    const pid_t child = fork();
    if (!child) {
        if (setresgid(10409,10409,10409) || setresuid(10409,10409,10409)) _exit(2);
        struct stat st{}; struct statfs fs{}; char link[1024]{};
        const auto path = "/proc/self/fd/" + std::to_string(fd);
        const bool metadata = !fstat(fd,&st) && !fstatfs(fd,&fs);
        const auto length = readlink(path.c_str(),link,sizeof(link)-1);
        std::string data(3235,'\0');
        const bool content = pread(fd,data.data(),data.size(),0)==3235 && data==std::string(3235,'x');
        printf("stage=%s uid=%d metadata=%d size=%lld fs=0x%lx path=%s content=%d\n",stage,getuid(),metadata,
            static_cast<long long>(st.st_size),static_cast<unsigned long>(fs.f_type),length>=0?link:"unreadable",content);
        fflush(stdout); _exit(metadata && content && st.st_size==expected_size ? 0:1);
    }
    int status=0;
    return child>0 && waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status);
}

/** Pin all temporary rule inodes until reboot; the native GKI ABI has no exact-rule deletion operation. */
int main() {
    setbuf(stdout,nullptr);
    if (geteuid() || unshare(CLONE_NEWNS) || mount(nullptr,"/",nullptr,MS_PRIVATE|MS_REC,nullptr)) return 2;
    char directory[]="/data/local/tmp/na-native-source-XXXXXX";
    if (!mkdtemp(directory)) return 3;
    if (mount("tmpfs",directory,"tmpfs",MS_NOSUID|MS_NODEV,"mode=0700")) { rmdir(directory); return 3; }
    const std::string path=std::string(directory)+"/cpuinfo";
    int fd=open(path.c_str(),O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);
    const std::string data(3235,'x');
    if (fd<0 || write(fd,data.data(),data.size())!=3235) return 4;
    // A fresh proc superblock confines the source rule to this disposable namespace.
    if (mount("proc","/proc","proc",MS_NOSUID|MS_NODEV|MS_NOEXEC,"hidepid=2,gid=3009")) return 5;
    const int pin=open("/proc/cpuinfo",O_PATH|O_CLOEXEC);
    if (pin<0) return 5;
    struct stat held{};
    if (fstat(fd,&held) || !inspect(fd,"baseline",3235)) return 6;
    struct Redirect { char target[256],source[256]; int scheme,error; } redirect{};
    strcpy(redirect.target,"/proc/cpuinfo"); strcpy(redirect.source,path.c_str());
    redirect.scheme=3; redirect.error=126;
    syscall(SYS_reboot,0xDEADBEEFUL,0xFAFAFAFAUL,0x555c0UL,&redirect);
    printf("redirect_result=%d\n",redirect.error);
    inspect(fd,"reverse_registered",3235);
    struct Kstat {
        bool fixed; unsigned long target_ino; char path[256]; unsigned long ino,dev;
        unsigned nlink; long long size; long atime; unsigned long atime_ns; long mtime;
        unsigned long mtime_ns; long ctime; unsigned long ctime_ns; long long blocks; long block_size; int flags,error;
    } kstat{};
    static_assert(sizeof(Kstat)==376 && offsetof(Kstat,error)==372,"arm64 native SUSFS ABI");
    kstat.fixed=true; kstat.target_ino=held.st_ino; strcpy(kstat.path,path.c_str());
    kstat.flags=1<<3; kstat.size=0; kstat.error=126;
    syscall(SYS_reboot,0xDEADBEEFUL,0xFAFAFAFAUL,0x55572UL,&kstat);
    printf("kstat_result=%d\n",kstat.error);
    const bool size_fixed=inspect(fd,"kstat_registered",0);
    printf("probe_finished size_fixed=%d hold_pid=%d scratch=%s cleanup=REBOOT_REQUIRED\n",size_fixed,getpid(),directory);
    // Never release/reuse the test inodes while the kernel's rules still reference their dev/ino pairs.
    for (;;) pause();
}
