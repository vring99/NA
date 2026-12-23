"""Exercise the actual exported-VFS source opener with controlled lookup, permission and reference boundaries."""
import argparse
from pathlib import Path
import subprocess


def main():
    """Check current-caller credentials, native errors, O_PATH, symlinks and read-only source lifetime on cloud."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    text = (Path(__file__).resolve().parents[1] / 'kernel/filesystem.c').read_text()
    start = text.index('/** Resolve a path under a pinned source')
    end = text.index('\n/**', start + 4)
    actual = text[start:end]
    prefix = r'''
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <initializer_list>
#define KERNEL_VERSION(a,b,c) ((a)*65536+(b)*256+(c))
#define LINUX_VERSION_CODE KERNEL_VERSION(6,12,0)
constexpr int LOOKUP_FOLLOW=1,LOOKUP_DIRECTORY=2,MAY_READ=4,MAY_OPEN=32;
struct inode {mode_t i_mode;};
struct dentry {inode *node;};
struct path {struct dentry *dentry;void *mnt;};
struct file {};
struct cred {} caller;
inode lower{S_IFREG|0444};
dentry lower_entry{&lower};
path resolved{&lower_entry,reinterpret_cast<void *>(1)};
file opened;
int lookup_error=0,permission_error=0,open_error=0;
unsigned lookups=0,permissions=0,opens=0,releases=0,seen_lookup=0,seen_mask=0;
bool owns_inode=true,correct_credentials=true;
const path *expected_root=nullptr;
const char *seen_relative=nullptr;
/** Preserve kernel error pointers without invoking a real kernel operation. */
file *ERR_PTR(int error){return reinterpret_cast<file *>(static_cast<intptr_t>(error));}
/** Record only the genuine lookup boundary consumed by the extracted function. */
int vfs_path_lookup(dentry *entry,void *mount,const char *name,unsigned flags,path *out){
    ++lookups;seen_lookup=flags;seen_relative=name;
    correct_credentials=correct_credentials&&expected_root&&entry==expected_root->dentry&&mount==expected_root->mnt;
    if(lookup_error)return lookup_error;
    *out=resolved;
    return 0;
}
/** Return exactly the source inode selected by the independent lookup fixture. */
inode *d_inode(dentry *entry){return entry->node;}
/** Preserve a native mapped-mount identity at the permission boundary. */
void *mnt_idmap(void *mount){return mount;}
/** Return the current caller object; no installer credential or override exists in this fixture. */
const cred *current_cred(){return &caller;}
/** Inject the native DAC/LSM result while recording the requested access bits. */
int inode_permission(void *,inode *,int mask){++permissions;seen_mask=mask;return permission_error;}
/** Preserve the actual ownership verdict used for O_NOATIME. */
bool inode_owner_or_capable(void *,inode *){return owns_inode;}
/** Record actual credential forwarding and retain a native file-open error. */
file *dentry_open(const path *,int,const cred *who){++opens;correct_credentials=correct_credentials&&who==&caller;return open_error?ERR_PTR(open_error):&opened;}
/** Account for every successful lookup reference release. */
void path_put(path *){++releases;}
/** Reset independent boundary observations for the next source-open outcome. */
void reset(){
    lookup_error=permission_error=open_error=0;lookups=permissions=opens=releases=seen_lookup=seen_mask=0;
    owns_inode=correct_credentials=true;lower.i_mode=S_IFREG|0444;lower_entry.node=&lower;seen_relative=nullptr;
}
'''
    suffix = r'''
/** Assert independent permission/error/lifetime outcomes against the real source function. */
int main(){
    unsigned checks=0,failures=0;
    const auto check=[&](bool ok,const char *name){++checks;if(!ok){++failures;std::fprintf(stderr,"FAIL %s\n",name);}};
    inode root_inode{S_IFDIR|0555};
    dentry root_entry{&root_inode};
    path root{&root_entry,reinterpret_cast<void *>(2)};expected_root=&root;
    reset();check(na_cpu_fs_open_source_root(&root,"devices/system/cpu",O_RDONLY)==&opened,"ordinary source open succeeds");
    check(lookups==1&&permissions==1&&opens==1&&releases==1&&seen_mask==(MAY_OPEN|MAY_READ)&&correct_credentials,"source read uses current credentials and native checks once");
    reset();lower.i_mode=S_IFLNK|0777;
    check(na_cpu_fs_open_source_root(&root,"link",O_PATH|O_NOFOLLOW)==&opened&&seen_lookup==0&&permissions==0&&releases==1,"O_PATH no-follow retains native symlink metadata");
    reset();lower.i_mode=S_IFLNK|0777;
    check(na_cpu_fs_open_source_root(&root,"link",O_NOFOLLOW)==ERR_PTR(-ELOOP)&&opens==0&&releases==1,"ordinary no-follow symlink remains ELOOP");
    reset();lower.i_mode=S_IFDIR|0555;
    check(na_cpu_fs_open_source_root(&root,"",O_PATH|O_DIRECTORY)==&opened&&seen_lookup==(LOOKUP_FOLLOW|LOOKUP_DIRECTORY)&&std::strcmp(seen_relative,".")==0,"empty relative path and directory intent are preserved");
    for(int error:{-EACCES,-EPERM,-ENOENT,-EIO}){
        reset();lookup_error=error;
        check(na_cpu_fs_open_source_root(&root,"node",O_RDONLY)==ERR_PTR(error)&&permissions==0&&opens==0&&releases==0,"native lookup failure stays unchanged");
        reset();permission_error=error;
        check(na_cpu_fs_open_source_root(&root,"node",O_RDONLY)==ERR_PTR(error)&&opens==0&&releases==1,"native permission failure stays unchanged");
        reset();open_error=error;
        check(na_cpu_fs_open_source_root(&root,"node",O_RDONLY)==ERR_PTR(error)&&opens==1&&releases==1,"native file-open failure releases its path");
    }
    reset();owns_inode=false;
    check(na_cpu_fs_open_source_root(&root,"node",O_NOATIME)==ERR_PTR(-EPERM)&&opens==0&&releases==1,"O_NOATIME denial remains EPERM");
    reset();check(na_cpu_fs_open_source_root(&root,"node",O_NOATIME)==&opened&&releases==1,"permitted O_NOATIME stays permitted");
    for(int flags:{O_WRONLY,O_RDWR,O_CREAT,O_TRUNC}){
        reset();check(na_cpu_fs_open_source_root(&root,"node",flags)==ERR_PTR(-EROFS)&&lookups==0,"source view never acquires write access");
    }
    reset();lower_entry.node=nullptr;
    check(na_cpu_fs_open_source_root(&root,"node",O_RDONLY)==ERR_PTR(-ENOENT)&&releases==1&&opens==0,"negative lookup is released and stays missing");
    std::printf("source_open checks=%u failures=%u scope=actual-function-host-boundaries kernel_loaded=false\n",checks,failures);
    return failures?1:0;
}
'''
    args.output.mkdir(parents=True, exist_ok=True)
    source = args.output / 'open-source.cpp'
    source.write_text(prefix + actual + suffix)
    for variant, flags in [('normal', ['-O2']),
                           ('sanitized', ['-O1', '-g', '-fsanitize=address,undefined', '-fno-omit-frame-pointer'])]:
        binary = args.output / ('open-source-' + variant)
        subprocess.run(['g++', '-std=c++17', '-Wall', '-Wextra', '-Werror', *flags,
                        str(source), '-o', str(binary)], check=True, timeout=60)
        subprocess.run([str(binary)], check=True, timeout=30)


if __name__ == '__main__':
    main()
