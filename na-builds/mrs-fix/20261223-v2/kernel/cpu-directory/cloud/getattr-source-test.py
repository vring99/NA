"""Verify the actual SOURCE getattr callback against the public Android VFS flag and permission contract."""
import argparse
from pathlib import Path
import subprocess


def main():
    """Reject forwarding an internal getattr marker while preserving native errors and real wrapper metadata."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    text = (Path(__file__).resolve().parents[1] / "kernel/filesystem.c").read_text()
    start = text.index("/** Recheck native metadata")
    end = text.index("\n/**", start + 4)
    actual = text[start:end]
    prefix = r'''
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#define KERNEL_VERSION(a,b,c) ((a)*65536+(b)*256+(c))
#define LINUX_VERSION_CODE KERNEL_VERSION(6,12,0)
using u32=uint32_t;
constexpr unsigned AT_STATX_SYNC_TYPE=0x6000,AT_STATX_FORCE_SYNC=0x2000,AT_GETATTR_NOSEC=0x80000000U;
struct mnt_idmap {};
struct super_block {unsigned s_dev;};
struct inode {super_block *i_sb;unsigned i_ino;const char *i_private;};
struct dentry {inode *node;};
struct path {dentry *dentry;};
struct file {};
struct kstat {unsigned dev,ino,mode;};
file reference;
int resolve_error=0,native_error=0;
unsigned lookups=0,getattrs=0,releases=0,seen_mask=0,seen_flags=0,seen_lookup=99;
/** Resolve only under the current callback's caller, recording every native lookup error. */
int na_cpu_fs_source_path(inode *,const char *,unsigned flags,path *,file **out){
    ++lookups;seen_lookup=flags;if(resolve_error)return resolve_error;*out=&reference;return 0;
}
/** Resolve the callback's actual wrapper inode. */
inode *d_inode(dentry *entry){return entry->node;}
/** Model the public VFS entrypoint's internal-marker rejection and native security verdict. */
int vfs_getattr(const path *,kstat *out,u32 mask,unsigned flags){
    ++getattrs;seen_mask=mask;seen_flags=flags;
    if(flags&AT_GETATTR_NOSEC)return -EPERM;
    if(native_error)return native_error;
    *out={11,22,0444};return 0;
}
/** Account for the original lower-path reference on every result. */
void fput(file *){++releases;}
/** Reset independent boundary observations for the next callback. */
void reset(){resolve_error=native_error=0;lookups=getattrs=releases=seen_mask=seen_flags=0;seen_lookup=99;}
'''
    # Use an ordinary member name in this C++ boundary fixture to avoid a C tag/member naming diagnostic.
    prefix = prefix.replace("struct path {dentry *dentry;};", "struct path {struct dentry *dentry;};")
    suffix = r'''
/** Require public flags, fresh security checks and exact native failures across ordinary and internal-marked calls. */
int main(){
    unsigned checks=0,failures=0;
    const auto check=[&](bool ok,const char *name){++checks;if(!ok){++failures;std::fprintf(stderr,"FAIL %s\n",name);}};
    super_block super{33};inode node{&super,44,"devices/system/cpu/uevent"};dentry entry{&node};path wrapper{&entry};kstat stat{};
    for(unsigned flags:{0U,AT_STATX_FORCE_SYNC,AT_GETATTR_NOSEC,AT_GETATTR_NOSEC|AT_STATX_FORCE_SYNC}){
        reset();
        check(na_cpu_fs_source_getattr(nullptr,&wrapper,&stat,0x7ff,flags)==0,"getattr accepts caller marker without leaking it to public VFS");
        check(lookups==1&&getattrs==1&&releases==1&&seen_lookup==0&&seen_mask==0x7ff&&seen_flags==(flags&AT_STATX_SYNC_TYPE),"lower getattr receives public flags and runs exactly once");
        check(stat.dev==33&&stat.ino==44&&stat.mode==0444,"wrapper identity and original mode remain distinct and accurate");
    }
    for(int error:{-EACCES,-EPERM,-ENOENT,-EIO}){
        reset();resolve_error=error;
        check(na_cpu_fs_source_getattr(nullptr,&wrapper,&stat,0x7ff,AT_GETATTR_NOSEC)==error&&getattrs==0&&releases==0,"native lookup error is preserved");
        reset();native_error=error;
        check(na_cpu_fs_source_getattr(nullptr,&wrapper,&stat,0x7ff,AT_GETATTR_NOSEC)==error&&getattrs==1&&releases==1,"native LSM/getattr error is preserved");
    }
    std::printf("source_getattr checks=%u failures=%u scope=actual-function-public-VFS-boundary kernel_loaded=false\n",checks,failures);
    return failures?1:0;
}
'''
    args.output.mkdir(parents=True, exist_ok=True)
    for variant, body, flags in (
        ("normal", actual, ["-O2"]),
        ("sanitized", actual, ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
        ("internal-flag-control", actual.replace("flags & AT_STATX_SYNC_TYPE", "flags"), ["-O2"]),
    ):
        assert body != actual if variant == "internal-flag-control" else True
        source = args.output / (variant + ".cpp")
        source.write_text(prefix + body + suffix)
        binary = args.output / variant
        subprocess.run(["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", *flags,
                        str(source), "-o", str(binary)], check=True, timeout=60)
        result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        (args.output / (variant + ".log")).write_text(result.stdout + result.stderr)
        print(result.stdout, end="", flush=True)
        if variant == "internal-flag-control":
            assert result.returncode != 0, "Old internal-marker forwarding unexpectedly passed"
        elif result.returncode:
            raise RuntimeError(result.stderr)


if __name__ == "__main__":
    main()
