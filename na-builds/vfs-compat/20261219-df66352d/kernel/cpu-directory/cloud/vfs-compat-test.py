"""Exercise the actual 6.1/6.6 VFS resolver, native failures and unchanged family boundaries."""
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
struct user_namespace {};
struct dentry {};
struct delayed_call {};
struct file {};
struct cred {};
struct kstat {};
struct iov_iter {};
using umode_t=unsigned short;
using u32=uint32_t;
using rwf_t=int;
using test_offset=long long;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,1,0) && LINUX_VERSION_CODE < KERNEL_VERSION(6,2,0)
using permission_owner=user_namespace;
#else
using permission_owner=mnt_idmap;
#endif
path expected_path;
inode expected_inode;
permission_owner expected_idmap;
dentry expected_dentry;
delayed_call expected_done;
cred expected_cred;
kstat expected_stat;
iov_iter expected_iter;
test_offset expected_position=17;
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
int inode_permission(permission_owner *idmap,inode *node,int mask){
    ++native_calls;arguments_ok=arguments_ok&&idmap==&expected_idmap&&node==&expected_inode&&mask==37;
    return native_error;
}
/** Retain the caller's symlink release handle and native link error exactly. */
const char *vfs_get_link(dentry *entry,delayed_call *done){
    ++native_calls;arguments_ok=arguments_ok&&entry==&expected_dentry&&done==&expected_done;
    return native_error?reinterpret_cast<const char *>(static_cast<intptr_t>(native_error)):"../cpu0";
}
/** Preserve the source path, caller credentials and the original open result. */
file *dentry_open(const path *root,int flags,const cred *caller){
    ++native_calls;arguments_ok=arguments_ok&&root==&expected_path&&flags==73&&caller==&expected_cred;
    return native_error?reinterpret_cast<file *>(static_cast<intptr_t>(native_error)):&native_file;
}
/** Forward public metadata flags and output ownership without replacing the native permission decision. */
int vfs_getattr(const path *root,kstat *out,u32 mask,unsigned flags){
    ++native_calls;arguments_ok=arguments_ok&&root==&expected_path&&out==&expected_stat&&mask==0x7ff&&flags==0x2000;
    return native_error;
}
/** Preserve the iterator, position pointer, flags and native short-read or failure result. */
long vfs_iter_read(file *source,iov_iter *iter,test_offset *position,rwf_t flags){
    ++native_calls;arguments_ok=arguments_ok&&source==&native_file&&iter==&expected_iter&&position==&expected_position&&flags==9;
    return native_error?native_error:23;
}
const auto original_open=&file_open_root;
const auto original_permission=&inode_permission;
const auto original_get_link=&vfs_get_link;
const auto original_dentry_open=&dentry_open;
const auto original_getattr=&vfs_getattr;
const auto original_iter_read=&vfs_iter_read;
struct kprobe {const char *symbol_name;unsigned flags;void *addr;};
/** Inject missing, rejected and empty resolutions while accounting for every successful registration. */
int register_kprobe(kprobe *probe){
    const unsigned index=attempts++;
    disabled_only=disabled_only&&probe->flags==KPROBE_FLAG_DISABLED;
    if(index==fail_at)return register_error;
    if(!std::strcmp(probe->symbol_name,"file_open_root"))probe->addr=reinterpret_cast<void *>(original_open);
    else if(!std::strcmp(probe->symbol_name,"inode_permission"))probe->addr=reinterpret_cast<void *>(original_permission);
    else if(!std::strcmp(probe->symbol_name,"vfs_get_link"))probe->addr=reinterpret_cast<void *>(original_get_link);
    else if(!std::strcmp(probe->symbol_name,"dentry_open"))probe->addr=reinterpret_cast<void *>(original_dentry_open);
    else if(!std::strcmp(probe->symbol_name,"vfs_getattr"))probe->addr=reinterpret_cast<void *>(original_getattr);
    else if(!std::strcmp(probe->symbol_name,"vfs_iter_read"))probe->addr=reinterpret_cast<void *>(original_iter_read);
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
#if NA_CPU_VFS_COMPAT_61 || (LINUX_VERSION_CODE >= KERNEL_VERSION(6,6,0) && LINUX_VERSION_CODE < KERNEL_VERSION(6,7,0))
    na_cpu_native_open_root=nullptr;na_cpu_native_permission=nullptr;na_cpu_native_get_link=nullptr;
#if NA_CPU_VFS_COMPAT_61
    na_cpu_native_dentry_open=nullptr;na_cpu_native_getattr=nullptr;na_cpu_native_iter_read=nullptr;
#endif
#endif
}
/** Observe the entire publication table, including the three additional 6.1-only interfaces. */
bool table_empty(){
#if NA_CPU_VFS_COMPAT_61 || (LINUX_VERSION_CODE >= KERNEL_VERSION(6,6,0) && LINUX_VERSION_CODE < KERNEL_VERSION(6,7,0))
    bool empty=!na_cpu_native_open_root&&!na_cpu_native_permission&&!na_cpu_native_get_link;
#if NA_CPU_VFS_COMPAT_61
    empty=empty&&!na_cpu_native_dentry_open&&!na_cpu_native_getattr&&!na_cpu_native_iter_read;
#endif
    return empty;
#else
    return true;
#endif
}
/** Verify failure atomicity and native error forwarding against the actual resolver for each selected family. */
int main(){
    unsigned checks=0,failures=0;
    const auto check=[&](bool ok,const char *name){++checks;if(!ok){++failures;std::fprintf(stderr,"FAIL %s\n",name);}};
    reset();check(na_cpu_fs_vfs_init()==0,"complete native VFS initialization succeeds");
#if NA_CPU_VFS_COMPAT_61 || (LINUX_VERSION_CODE >= KERNEL_VERSION(6,6,0) && LINUX_VERSION_CODE < KERNEL_VERSION(6,7,0))
    static_assert(std::is_same_v<decltype(na_cpu_native_open_root),std::remove_const_t<decltype(original_open)>>);
    static_assert(std::is_same_v<decltype(na_cpu_native_permission),std::remove_const_t<decltype(original_permission)>>);
    const unsigned expected_resolutions=NA_CPU_VFS_COMPAT_61?6:3;
    check(attempts==expected_resolutions&&registered==expected_resolutions&&unregistered==expected_resolutions&&live==0&&disabled_only,"all resolutions leave zero live or enabled probes");
    check(na_cpu_native_open_root==original_open&&na_cpu_native_permission==original_permission&&na_cpu_native_get_link==original_get_link,"published addresses identify the three original native functions");
#if NA_CPU_VFS_COMPAT_61
    static_assert(std::is_same_v<decltype(na_cpu_native_dentry_open),std::remove_const_t<decltype(original_dentry_open)>>);
    static_assert(std::is_same_v<decltype(na_cpu_native_getattr),std::remove_const_t<decltype(original_getattr)>>);
    static_assert(std::is_same_v<decltype(na_cpu_native_iter_read),std::remove_const_t<decltype(original_iter_read)>>);
    check(na_cpu_native_dentry_open==original_dentry_open&&na_cpu_native_getattr==original_getattr&&na_cpu_native_iter_read==original_iter_read,"6.1 resolves the three additional original VFS interfaces");
#endif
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
        opened=dentry_open(&expected_path,73,&expected_cred);
        check(opened==(error?reinterpret_cast<file *>(static_cast<intptr_t>(error)):&native_file),"native descriptor-open result and caller credentials are unchanged");
        check(vfs_getattr(&expected_path,&expected_stat,0x7ff,0x2000)==error,"native metadata output and permission errors are unchanged");
        check(vfs_iter_read(&native_file,&expected_iter,&expected_position,9)==(error?error:23),"native short read, iterator and offset ownership are unchanged");
        check(native_calls==6&&arguments_ok,"all caller arguments and delayed-release ownership are unchanged");
    }
#if NA_CPU_VFS_COMPAT_61 || (LINUX_VERSION_CODE >= KERNEL_VERSION(6,6,0) && LINUX_VERSION_CODE < KERNEL_VERSION(6,7,0))
    const char *names[]={"file_open_root","inode_permission","vfs_get_link"
#if NA_CPU_VFS_COMPAT_61
        ,"dentry_open","vfs_getattr","vfs_iter_read"
#endif
    };
    for(unsigned index=0;index<ARRAY_SIZE(names);++index){
        for(int error:{-ENOENT,-EACCES,-EPERM,-ENOMEM}){
            reset();fail_at=index;register_error=error;
            check(na_cpu_fs_vfs_init()==error,"resolution failure preserves its original errno");
            check(attempts==index+1&&registered==index&&unregistered==index&&live==0&&disabled_only,"early failure releases only probes that registered");
            check(table_empty(),"failed initialization never publishes a partial function table");
            check(logged_error==error&&!std::strcmp(logged_symbol,names[index]),"failure identifies its exact native interface");
        }
        reset();null_at=index;
        check(na_cpu_fs_vfs_init()==-ENOENT,"empty resolution is rejected");
        check(registered==index+1&&unregistered==index+1&&live==0,"empty resolution releases its registered probe");
        check(table_empty(),"empty resolution cannot expose a partial function table");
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
                for major, minor in ((5, 10), (5, 15), (6, 0), (6, 1), (6, 2), (6, 5), (6, 6), (6, 7), (6, 12), (6, 18))]
    for minor in (1, 6):
        version = 6 * 65536 + minor * 256
        variants.append(('enabled-probe-control-6-' + str(minor), version,
                         actual.replace('.flags = KPROBE_FLAG_DISABLED', '.flags = 0'), []))
        if args.sanitize:
            variants.append(('6-' + str(minor) + '-sanitized', version, actual,
                             ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']))
    variants.append(('probe-leak-control-6-1', 6 * 65536 + 256,
                     actual.replace('unregister_kprobe(&probe);', '/* deliberately leaked probe */'), []))
    for name, version, body, flags in variants:
        source, binary = args.output / (name + '.cpp'), args.output / (name + ('.exe' if Path(args.compiler).suffix == '.exe' else ''))
        source.write_text(fixture(body), encoding='utf-8')
        subprocess.run([args.compiler, '-std=gnu++17', '-O1', '-Wall', '-Wextra', '-Werror',
                        '-Wno-missing-field-initializers', '-DTEST_KERNEL_VERSION=' + str(version),
                        *flags, str(source), '-o', str(binary)], check=True, timeout=60)
        result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        (args.output / (name + '.log')).write_text(result.stdout + result.stderr, encoding='utf-8')
        print(result.stdout, end='', flush=True)
        if name.startswith(('enabled-probe-control-', 'probe-leak-control-')):
            assert result.returncode != 0, 'Enabled-probe regression was not detected'
        elif result.returncode:
            raise RuntimeError(result.stderr)


if __name__ == '__main__':
    main()
