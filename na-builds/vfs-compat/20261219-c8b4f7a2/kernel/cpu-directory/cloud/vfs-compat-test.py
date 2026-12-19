"""Exercise the actual 6.6 VFS resolver, native failures and unchanged family boundaries."""
import argparse
from pathlib import Path
import subprocess


def fixture(actual):
    """Wrap the real resolver with independently controlled registration and native VFS outcomes."""
    prefix = r'''
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <type_traits>
#define KERNEL_VERSION(a,b,c) ((a)*65536+(b)*256+(c))
#define LINUX_VERSION_CODE TEST_KERNEL_VERSION
#define ARRAY_SIZE(value) (sizeof(value)/sizeof((value)[0]))
#define __ro_after_init
constexpr unsigned KPROBE_FLAG_DISABLED=1;
struct path {};
struct inode {};
struct mnt_idmap {};
struct dentry {};
struct delayed_call {};
struct file {};
using umode_t=unsigned short;
path expected_path;
inode expected_inode;
mnt_idmap expected_idmap;
dentry expected_dentry;
delayed_call expected_done;
file native_file;
int native_error=0;
unsigned native_calls=0,attempts=0,registered=0,unregistered=0,live=0;
unsigned fail_at=99,null_at=99;
int register_error=-ENOENT,logged_error=0;
bool arguments_ok=true,disabled_only=true;
char logged_symbol[64]{};
/** Preserve source-root arguments and a native file-open failure without emulating permission checks. */
file *file_open_root(const path *root,const char *name,int flags,umode_t mode){
    ++native_calls;arguments_ok=arguments_ok&&root==&expected_path&&!std::strcmp(name,"cpu0")&&flags==73&&mode==0;
    return native_error?reinterpret_cast<file *>(static_cast<intptr_t>(native_error)):&native_file;
}
/** Return an independent native DAC/LSM decision using the exact mapped-mount function prototype. */
int inode_permission(mnt_idmap *idmap,inode *node,int mask){
    ++native_calls;arguments_ok=arguments_ok&&idmap==&expected_idmap&&node==&expected_inode&&mask==37;
    return native_error;
}
/** Retain the caller's symlink release handle and native link error exactly. */
const char *vfs_get_link(dentry *entry,delayed_call *done){
    ++native_calls;arguments_ok=arguments_ok&&entry==&expected_dentry&&done==&expected_done;
    return native_error?reinterpret_cast<const char *>(static_cast<intptr_t>(native_error)):"../cpu0";
}
const auto original_open=&file_open_root;
const auto original_permission=&inode_permission;
const auto original_get_link=&vfs_get_link;
struct kprobe {const char *symbol_name;unsigned flags;void *addr;};
/** Inject missing, rejected and empty resolutions while accounting for every successful registration. */
int register_kprobe(kprobe *probe){
    const unsigned index=attempts++;
    disabled_only=disabled_only&&probe->flags==KPROBE_FLAG_DISABLED;
    if(index==fail_at)return register_error;
    if(!std::strcmp(probe->symbol_name,"file_open_root"))probe->addr=reinterpret_cast<void *>(original_open);
    else if(!std::strcmp(probe->symbol_name,"inode_permission"))probe->addr=reinterpret_cast<void *>(original_permission);
    else if(!std::strcmp(probe->symbol_name,"vfs_get_link"))probe->addr=reinterpret_cast<void *>(original_get_link);
    else return -ENOENT;
    if(index==null_at)probe->addr=nullptr;
    ++registered;++live;return 0;
}
/** Require successful ownership before releasing a disabled probe. */
void unregister_kprobe(kprobe *){if(!live)arguments_ok=false;else --live;++unregistered;}
/** Record a bounded failure diagnostic without exposing a function address. */
void record_error(const char *,const char *symbol,int error){
    std::snprintf(logged_symbol,sizeof(logged_symbol),"%s",symbol);logged_error=error;
}
#define pr_err(...) record_error(__VA_ARGS__)
'''
    suffix = r'''
/** Reset only test state; the module itself initializes once before exposing any filesystem objects. */
void reset(){
    native_error=logged_error=0;native_calls=attempts=registered=unregistered=live=0;
    fail_at=null_at=99;register_error=-ENOENT;arguments_ok=disabled_only=true;logged_symbol[0]=0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,6,0) && LINUX_VERSION_CODE < KERNEL_VERSION(6,7,0)
    na_cpu_native_open_root=nullptr;na_cpu_native_permission=nullptr;na_cpu_native_get_link=nullptr;
#endif
}
/** Verify failure atomicity and native error forwarding against the actual resolver for each selected family. */
int main(){
    unsigned checks=0,failures=0;
    const auto check=[&](bool ok,const char *name){++checks;if(!ok){++failures;std::fprintf(stderr,"FAIL %s\n",name);}};
    reset();check(na_cpu_fs_vfs_init()==0,"complete native VFS initialization succeeds");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,6,0) && LINUX_VERSION_CODE < KERNEL_VERSION(6,7,0)
    static_assert(std::is_same_v<decltype(na_cpu_native_open_root),std::remove_const_t<decltype(original_open)>>);
    check(attempts==3&&registered==3&&unregistered==3&&live==0&&disabled_only,"all resolutions leave zero live or enabled probes");
    check(na_cpu_native_open_root==original_open&&na_cpu_native_permission==original_permission&&na_cpu_native_get_link==original_get_link,"published addresses identify the three original native functions");
#else
    check(attempts==0&&registered==0&&live==0,"other kernel families keep their direct exported VFS calls");
#endif
    for(int error:{0,-EACCES,-EPERM,-ENOENT,-EIO}){
        native_error=error;native_calls=0;arguments_ok=true;
        auto *opened=file_open_root(&expected_path,"cpu0",73,0);
        check(opened==(error?reinterpret_cast<file *>(static_cast<intptr_t>(error)):&native_file),"file-open result is unchanged");
        check(inode_permission(&expected_idmap,&expected_inode,37)==error,"native DAC and LSM rejection is unchanged");
        const char *link=vfs_get_link(&expected_dentry,&expected_done);
        check(error?link==reinterpret_cast<const char *>(static_cast<intptr_t>(error)):!std::strcmp(link,"../cpu0"),"native link result and error are unchanged");
        check(native_calls==3&&arguments_ok,"all caller arguments and delayed-release ownership are unchanged");
    }
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,6,0) && LINUX_VERSION_CODE < KERNEL_VERSION(6,7,0)
    const char *names[]={"file_open_root","inode_permission","vfs_get_link"};
    for(unsigned index=0;index<3;++index){
        for(int error:{-ENOENT,-EACCES,-EPERM,-ENOMEM}){
            reset();fail_at=index;register_error=error;
            check(na_cpu_fs_vfs_init()==error,"resolution failure preserves its original errno");
            check(attempts==index+1&&registered==index&&unregistered==index&&live==0&&disabled_only,"early failure releases only probes that registered");
            check(!na_cpu_native_open_root&&!na_cpu_native_permission&&!na_cpu_native_get_link,"failed initialization never publishes a partial function table");
            check(logged_error==error&&!std::strcmp(logged_symbol,names[index]),"failure identifies its exact native interface");
        }
        reset();null_at=index;
        check(na_cpu_fs_vfs_init()==-ENOENT,"empty resolution is rejected");
        check(registered==index+1&&unregistered==index+1&&live==0,"empty resolution releases its registered probe");
        check(!na_cpu_native_open_root&&!na_cpu_native_permission&&!na_cpu_native_get_link,"empty resolution cannot expose a partial function table");
    }
#endif
    std::printf("vfs_compat kernel=%u checks=%u failures=%u scope=actual-resolver-boundaries kernel_loaded=false\n",LINUX_VERSION_CODE,checks,failures);
    return failures?1:0;
}
'''
    return prefix + actual + suffix


def main():
    """Compile family guards and failure controls in a caller-selected build directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--compiler', default='g++')
    parser.add_argument('--sanitize', action='store_true')
    args = parser.parse_args()
    text = (Path(__file__).resolve().parents[1] / 'kernel/filesystem.c').read_text(encoding='utf-8')
    start = text.index('/* NA_CPU_VFS_COMPAT_BEGIN */')
    end = text.index('/* NA_CPU_VFS_COMPAT_END */', start)
    actual = text[start:end]
    assert text.index('na_cpu_fs_vfs_init();', end) < text.index(
        'alloc_chrdev_region(&na_cpu_fs_device_base', end), 'VFS readiness must precede publication'
    args.output.mkdir(parents=True, exist_ok=True)
    variants = [(str(major) + '-' + str(minor), major * 65536 + minor * 256, actual, [])
                for major, minor in ((5, 10), (5, 15), (6, 1), (6, 5), (6, 6), (6, 7), (6, 12), (6, 18))]
    variants.append(('enabled-probe-control', 6 * 65536 + 6 * 256,
                     actual.replace('.flags = KPROBE_FLAG_DISABLED', '.flags = 0'), []))
    if args.sanitize:
        variants.append(('6-6-sanitized', 6 * 65536 + 6 * 256, actual,
                         ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']))
    for name, version, body, flags in variants:
        source, binary = args.output / (name + '.cpp'), args.output / (name + ('.exe' if Path(args.compiler).suffix == '.exe' else ''))
        source.write_text(fixture(body), encoding='utf-8')
        subprocess.run([args.compiler, '-std=gnu++17', '-O1', '-Wall', '-Wextra', '-Werror',
                        '-Wno-missing-field-initializers', '-DTEST_KERNEL_VERSION=' + str(version),
                        *flags, str(source), '-o', str(binary)], check=True, timeout=60)
        result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        (args.output / (name + '.log')).write_text(result.stdout + result.stderr, encoding='utf-8')
        print(result.stdout, end='', flush=True)
        if name == 'enabled-probe-control':
            assert result.returncode != 0, 'Enabled-probe regression was not detected'
        elif result.returncode:
            raise RuntimeError(result.stderr)


if __name__ == '__main__':
    main()
