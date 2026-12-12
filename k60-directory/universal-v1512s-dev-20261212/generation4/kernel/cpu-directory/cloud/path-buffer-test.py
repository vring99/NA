"""Exercise the actual kernel path-construction function with controlled allocation boundaries on cloud."""
import argparse
from pathlib import Path
import subprocess


def main():
    """Check exact path bytes, maximum lengths, allocation failure and lifetime with ASan/UBSan."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    text = (Path(__file__).resolve().parents[1] / 'kernel/filesystem.c').read_text()
    start = text.index('/** Allocate a bounded relative path')
    end = text.index('\n/**', start + 4)
    actual = text[start:end]
    prefix = r'''
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <limits>
#include <string>
constexpr size_t PATH_MAX=4096;
constexpr int GFP_KERNEL=0;
bool fail_allocation=false;
unsigned allocations=0, frees=0;
size_t allocated_size=0;
/** Substitute only the allocator boundary; the path function itself is extracted verbatim. */
char *kmalloc(size_t size,int) {
    if(fail_allocation)return nullptr;
    ++allocations; allocated_size=size; return static_cast<char *>(std::malloc(size));
}
/** Preserve the kernel's negative errno pointer convention for the real function. */
char *ERR_PTR(int error) {return reinterpret_cast<char *>(static_cast<intptr_t>(error));}
/** Release only a successful allocation returned by the tested function. */
void release(char *value) {++frees;std::free(value);}
'''
    suffix = r'''
/** Assert independent expected paths and errors without reproducing the implementation. */
int main() {
    unsigned checks=0,failures=0;
    const auto check=[&](bool ok,const char *name){++checks;if(!ok){++failures;std::fprintf(stderr,"FAIL %s\n",name);}};
    const auto expect=[&](const std::string &parent,const std::string &leaf,const std::string &expected) {
        char *value=na_cpu_fs_relative(parent.c_str(),leaf.data(),leaf.size());
        check(reinterpret_cast<intptr_t>(value)>0,"successful path allocation");
        if(reinterpret_cast<intptr_t>(value)>0) {
            check(std::string(value)==expected,"complete original bytes retained");
            check(allocated_size==expected.size()+1,"allocation includes the exact terminator");
            release(value);
        }
    };
    expect("","cpu0","cpu0");
    expect("devices/system/cpu","cpu0","devices/system/cpu/cpu0");
    expect("devices/system/cpu/cpu0","../cpu1","devices/system/cpu/cpu0/../cpu1");
    expect("","","");
    const std::string parent(4090,'p');
    expect(parent,"abcd",parent+"/abcd");
    const unsigned before=allocations;
    check(na_cpu_fs_relative(parent.c_str(),"abcde",5)==ERR_PTR(-ENAMETOOLONG),"overlong final path is rejected");
    const std::string oversized(4095,'p');
    check(na_cpu_fs_relative(oversized.c_str(),"x",1)==ERR_PTR(-ENAMETOOLONG),"overlong parent is rejected");
    check(na_cpu_fs_relative("","x",std::numeric_limits<size_t>::max())==ERR_PTR(-ENAMETOOLONG),"external length cannot overflow allocation arithmetic");
    check(allocations==before,"invalid lengths never allocate or copy leaf bytes");
    fail_allocation=true;
    check(na_cpu_fs_relative("devices/system/cpu","cpu0",4)==ERR_PTR(-ENOMEM),"allocator failure preserves ENOMEM");
    check(allocations==frees,"all successful paths are released");
    std::printf("path_buffer checks=%u failures=%u scope=actual-function-host-boundaries kernel_loaded=false\n",checks,failures);
    return failures?1:0;
}
'''
    args.output.mkdir(parents=True, exist_ok=True)
    source = args.output / 'path-buffer.cpp'
    source.write_text(prefix + actual + suffix)
    for variant, flags in [('normal', ['-O2']),
                           ('sanitized', ['-O1', '-g', '-fsanitize=address,undefined', '-fno-omit-frame-pointer'])]:
        binary = args.output / ('path-buffer-' + variant)
        subprocess.run(['g++', '-std=c++17', '-Wall', '-Wextra', '-Werror', *flags,
                        str(source), '-o', str(binary)], check=True, timeout=60)
        subprocess.run([str(binary)], check=True, timeout=30)


if __name__ == '__main__':
    main()
