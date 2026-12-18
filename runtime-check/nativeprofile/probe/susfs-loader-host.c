/* Exercise the complete freestanding loader with a fake init_module and kernel-log boundary. */
#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#undef assert
#define assert(condition) do { if (!(condition)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #condition); exit(1); } } while (0)
#define SUSFS_INSMOD_HOSTTEST
#include "../susfs-control/loader/susfs_insmod.c"

static jmp_buf exited;
static FILE *streams[32];
static const char *symbols_path;
static int result_code, init_calls, kmsg_reads, restored, fake_error, no_kmsg, log_done;
static char restriction[8] = "2\n";
static const char reason[] = "3,1,1000,-;fixture66: Unknown symbol strnlen_user (err -2)\n"
                             "3,3,1002,-;fixture612: Protected symbol: task_work_add (err -13)\n"
                             "3,2,1001,-;fixture66: compat66 secctx KCFI type check failed\n";

/* Only the syscall boundary is mocked; ELF parsing, naming, import decisions and error handling are real. */
sysarg sys6(sysarg n, sysarg a, sysarg b, sysarg c, sysarg d, sysarg e, sysarg f)
{
    int index;
    if (n == SYS_exit) { result_code = (int)a; longjmp(exited, 1); }
    if (n == SYS_openat) {
        const char *path = (const char *)b;
        if (!strcmp(path, "/proc/sys/kernel/kptr_restrict")) return 42;
        if (!strcmp(path, "/dev/kmsg")) return no_kmsg ? -13 : 43;
        if (!strcmp(path, "/proc/kmsg")) return -13;
        if (!strcmp(path, "/proc/kallsyms")) path = symbols_path;
        for (index = 3; index < 32; index++) if (!streams[index]) {
            streams[index] = fopen(path, "rb");
            return streams[index] ? index : -2;
        }
        return -24;
    }
    if (n == SYS_close) {
        if (a >= 3 && a < 32 && streams[a]) { fclose(streams[a]); streams[a] = NULL; }
        return 0;
    }
    if (n == SYS_read) {
        if (a == 42) { memcpy((void *)b, restriction, 2); return 2; }
        if (a == 43) {
            kmsg_reads++;
            if (log_done++) return -11;
            assert(init_calls == 1 && c >= sizeof(reason));
            memcpy((void *)b, reason, sizeof(reason) - 1);
            return sizeof(reason) - 1;
        }
        return (sysarg)fread((void *)b, 1, (size_t)c, streams[a]);
    }
    if (n == SYS_write) {
        if (a == 42) {
            assert(c < sizeof(restriction));
            memcpy(restriction, (void *)b, (size_t)c);
            if (init_calls && restriction[0] == '2') restored++;
            return c;
        }
        return (sysarg)fwrite((void *)b, 1, (size_t)c, stdout);
    }
    if (n == SYS_lseek) {
        if (a == 43) return 0;
        assert(a >= 3 && a < 32);
        fseek(streams[a], (long)b, (int)c);
        return ftell(streams[a]);
    }
    if (n == SYS_mmap) {
        void *buffer = malloc((size_t)b);
        assert(buffer);
        rewind(streams[e]);
        assert(fread(buffer, 1, (size_t)b, streams[e]) == (size_t)b);
        return (sysarg)buffer;
    }
    if (n == SYS_init_module) { init_calls++; return -fake_error; }
    assert(!"unexpected loader syscall");
    return -38;
}

/* Never load a module: the production syscall returns a controlled error to test strict rejection. */
int main(int argc, char **argv)
{
    char *arguments[] = {"susfs_insmod", "--module-name", "fixtureabcdefgh", NULL, "control_name=fixturectl"};
    assert(argc == 5);
    arguments[3] = argv[1];
    symbols_path = argv[2];
    fake_error = atoi(argv[3]);
    no_kmsg = atoi(argv[4]);
    if (!setjmp(exited)) insmod_main(5, arguments);
    printf("HOST strict_exit=%d init_calls=%d restored=%d kmsg_reads=%d\n",
           result_code, init_calls, restored, kmsg_reads);
    assert(result_code == fake_error && init_calls == 1 && restored == 1);
    return 0;
}
