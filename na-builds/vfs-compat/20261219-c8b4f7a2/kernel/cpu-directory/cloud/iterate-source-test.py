"""Exercise the actual directory iterator across repeated public-VFS calls and reopened source files."""
import argparse
from pathlib import Path
import subprocess


def main():
    """Require finite native enumeration, exact cookies, rewind and native errors; reject the pre-fix cursor control."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    text = (Path(__file__).resolve().parents[1] / "kernel/filesystem.c").read_text()
    start = text.index("/** Merge configured and native children")
    end = text.index("\nstatic const struct file_operations", start)
    actual = text[start:end]
    prefix = r'''
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <sys/types.h>
#define KERNEL_VERSION(a,b,c) ((a)*65536+(b)*256+(c))
#define LINUX_VERSION_CODE KERNEL_VERSION(6,12,0)
constexpr int NA_CPU_DIRECTORY_MAX_PATH=240, GFP_KERNEL=0, O_RDONLY=0, O_DIRECTORY=1, O_CLOEXEC=2;
constexpr int NA_CPU_DIRECTORY_DIRECTORY=1, DT_DIR=4, DT_REG=8;
struct na_cpu_directory_tree {} tree;
struct na_cpu_fs_snapshot {};
struct super_block {na_cpu_fs_snapshot *s_fs_info;};
struct inode {super_block *i_sb;const char *i_private;};
struct file {inode *node;loff_t f_pos;};
struct dir_context {
    bool (*actor)(dir_context *,const char *,int,loff_t,uint64_t,unsigned)=nullptr;
    loff_t pos=0;
};
struct na_cpu_directory_view {const char *path;unsigned identity;int kind;};
struct na_cpu_fs_source_iterator {
    dir_context context;dir_context *output;const na_cpu_directory_tree *tree;
    const na_cpu_fs_snapshot *snapshot;const char *parent;loff_t base;int error=0;
};
std::vector<std::string> observed;
unsigned available=1,opened=0,closed=0;
int source_error=0,iterate_error=0;
/** Preserve normal file and immutable snapshot identities at the extracted function's boundaries. */
inode *file_inode(file *value){return value->node;}
/** Return one immutable independent directory model. */
const na_cpu_directory_tree *na_cpu_fs_tree(super_block *){return &tree;}
/** Emit dots using the VFS's reserved first two cookies. */
bool dir_emit_dots(file *,dir_context *context){if(context->pos<2)context->pos=2;return true;}
/** Supply one configured child independently of the native directory stream. */
int na_cpu_directory_children(const na_cpu_directory_tree *,const char *,unsigned *ids,size_t,size_t *needed){
    *needed=1;if(ids)*ids=7;return 0;
}
/** Allocate the actual iterator's bounded identity array. */
unsigned *kcalloc(size_t n,size_t size,int){return static_cast<unsigned *>(std::calloc(n,size));}
/** Release exactly the temporary identity storage. */
void kfree(void *value){std::free(value);}
/** Keep the configured node distinct from lower source children. */
int na_cpu_directory_get(const na_cpu_directory_tree *,unsigned,na_cpu_directory_view *view){
    *view={"configured",7,0};return 0;
}
/** Limit each getdents-like call independently, without advancing a failed emission. */
bool dir_emit(dir_context *,const char *name,int length,uint64_t,unsigned){
    if(!available)return false;
    --available;observed.emplace_back(name,size_t(length));return true;
}
/** Each reopened native file starts at zero, just as an ordinary VFS open does. */
file *na_cpu_fs_source_open(inode *node,const char *,int){
    if(source_error)return reinterpret_cast<file *>(intptr_t(source_error));
    ++opened;return new file{node,0};
}
/** Recognize only a native error pointer, keeping reference ownership exact. */
bool IS_ERR(file *value){return intptr_t(value)<0;}
/** Preserve the lower open errno without translating it into an empty directory. */
int PTR_ERR(file *value){return int(intptr_t(value));}
/** Release the one lower file opened during this directory call. */
void fput(file *value){++closed;delete value;}
/** Translate native cookies into the configured-prefix cookie space at the real actor boundary. */
bool na_cpu_fs_source_emit(dir_context *context,const char *name,int length,loff_t offset,uint64_t ino,unsigned type){
    auto *iterator=reinterpret_cast<na_cpu_fs_source_iterator *>(context);
    iterator->output->pos=iterator->base+offset;
    return dir_emit(iterator->output,name,length,ino,type);
}
/** Model the documented public VFS boundary: iterate_dir starts from file->f_pos and stores its final position. */
int iterate_dir(file *source,dir_context *context){
    if(iterate_error)return iterate_error;
    context->pos=source->f_pos;
    const char *native[]={"lower-a","lower-b"};
    while(context->pos<2){
        const char *name=native[context->pos];
        if(!context->actor(context,name,int(std::strlen(name)),context->pos,10+context->pos,DT_REG))break;
        ++context->pos;
    }
    source->f_pos=context->pos;return 0;
}
'''
    suffix = r'''
/** Read through multiple short output buffers and require exactly one finite, seekable merged sequence. */
int main(){
    unsigned checks=0,failures=0;
    const auto check=[&](bool ok,const char *name){++checks;if(!ok){++failures;std::fprintf(stderr,"FAIL %s\n",name);}};
    na_cpu_fs_snapshot snapshot;super_block super{&snapshot};inode node{&super,"devices/soc0"};file wrapper{&node,0};
    dir_context context;
    for(unsigned attempt=0;attempt<5;++attempt){available=1;check(na_cpu_fs_iterate(&wrapper,&context)==0,"native enumeration call");}
    check(observed==std::vector<std::string>({"configured","lower-a","lower-b"}),"reopened source advances once and reaches EOF");
    check(context.pos==5,"configured and native cookies retain the final EOF position");
    check(opened==closed,"all lower references released");
    observed.clear();context.pos=0;available=8;
    check(na_cpu_fs_iterate(&wrapper,&context)==0&&observed==std::vector<std::string>({"configured","lower-a","lower-b"}),"rewind restores the same finite complete stream");
    observed.clear();available=8;
    check(na_cpu_fs_iterate(&wrapper,&context)==0&&observed.empty(),"EOF remains empty on repeated reads");
    source_error=-EACCES;
    check(na_cpu_fs_iterate(&wrapper,&context)==-EACCES,"native open denial remains EACCES");
    source_error=0;iterate_error=-EIO;
    check(na_cpu_fs_iterate(&wrapper,&context)==-EIO&&opened==closed,"native enumeration failure releases its reference");
    std::printf("source_iteration checks=%u failures=%u scope=actual-function-public-VFS-boundary kernel_loaded=false\n",checks,failures);
    return failures?1:0;
}
'''
    args.output.mkdir(parents=True, exist_ok=True)
    for variant, body, flags in (
        ("normal", actual, ["-O2"]),
        ("sanitized", actual, ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
        ("lost-cursor-control", actual.replace("        source->f_pos = iterator.context.pos;\n", ""), ["-O2"]),
    ):
        assert body != actual if variant == "lost-cursor-control" else True
        source = args.output / (variant + ".cpp")
        source.write_text(prefix + body + suffix)
        binary = args.output / variant
        subprocess.run(["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror", *flags,
                        str(source), "-o", str(binary)], check=True, timeout=60)
        result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        print(result.stdout, end="", flush=True)
        (args.output / (variant + ".log")).write_text(result.stdout + result.stderr)
        if variant == "lost-cursor-control":
            assert result.returncode != 0, "Pre-fix VFS cursor control unexpectedly passed"
        elif result.returncode:
            raise RuntimeError(result.stderr)


if __name__ == "__main__":
    main()
