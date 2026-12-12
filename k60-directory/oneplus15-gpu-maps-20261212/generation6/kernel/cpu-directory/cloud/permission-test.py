"""Compile the actual configured-directory permission function with controlled source lookup boundaries."""
import argparse
from pathlib import Path
import subprocess


def main():
    """Require explicit CPU parents to preserve prior behavior and other parents to retain native permission errors."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[1] / "kernel/filesystem.c"
    text = source.read_text()
    begin = text.index("/** Traverse configured virtual parents")
    end = text.index("\n/**", begin + 4)
    actual = text[begin:end]
    prefix = r'''
#include <cerrno>
#include <cstdio>
#include <cstring>
#define KERNEL_VERSION(a,b,c) ((a)*65536+(b)*256+(c))
#define LINUX_VERSION_CODE KERNEL_VERSION(5,10,0)
constexpr int MAY_READ=4, MAY_WRITE=2, MAY_EXEC=1, MAY_NOT_BLOCK=128, LOOKUP_FOLLOW=1;
struct na_cpu_fs_snapshot { bool source_system_root; } snapshot;
// Narrow fixture storage types retain C's implicit pointer conversions when compiling the real C body as C++.
struct super_block { na_cpu_fs_snapshot *s_fs_info; } super{&snapshot};
struct inode { super_block *i_sb; const char *i_private; };
struct file {};
struct path { void *dentry; } source_path{};
int lookup_error=0, permission_error=0, lookups=0, permission_calls=0, releases=0;
unsigned seen_flags=0;
file reference_file;
inode source_inode{&super,nullptr};
/** Record the actual function's source lookup mode and retain an injected native lookup failure. */
int na_cpu_fs_source_path(inode *, const char *, unsigned flags, path *out, file **ref) {
    ++lookups; seen_flags=flags; *out=source_path; *ref=&reference_file; return lookup_error;
}
/** Preserve the exact native permission verdict supplied at the syscall boundary. */
int inode_permission(inode *, int) { ++permission_calls; return permission_error; }
/** Return the independent lower inode observed by the permission function. */
inode *d_inode(void *) { return &source_inode; }
/** Account for one borrowed source reference release. */
void fput(file *) { ++releases; }
'''
    suffix = r'''
/** Exercise real source code with independent expected permission and lifetime outcomes. */
int main() {
    unsigned checks=0, failures=0;
    const auto check=[&](bool ok,const char *name) {
        ++checks; if(!ok){++failures;std::fprintf(stderr,"FAIL %s\n",name);}
    };
    inode current{&super,nullptr};
    snapshot.source_system_root=true;
    for(const char *name:{"devices/system/cpu","devices/system/cpu/cpu0/cpufreq","devices/system/cpu/cpufreq/policy0"}) {
        current.i_private=const_cast<char *>(name); lookups=0;
        lookup_error=-EACCES; permission_error=-EACCES;
        check(na_cpu_fs_directory_permission(&current,MAY_EXEC)==0 && lookups==0,
              "explicit CPU snapshot keeps its independent reference directories");
        check(na_cpu_fs_directory_permission(&current,MAY_WRITE)==-EACCES,"CPU snapshot remains read-only");
    }
    current.i_private=const_cast<char *>("devices/soc0"); lookup_error=0; permission_error=0;
    lookups=permission_calls=releases=0;
    check(na_cpu_fs_directory_permission(&current,MAY_READ)==0 && seen_flags==LOOKUP_FOLLOW &&
          lookups==1 && permission_calls==1 && releases==1,"source directory follows native symlinks and releases its reference");
    lookups=0; lookup_error=-EACCES;
    check(na_cpu_fs_directory_permission(&current,MAY_EXEC)==0 && lookups==0,
          "virtual absent children can be traversed without opening the native parent");
    lookup_error=0;
    permission_error=-EACCES;
    check(na_cpu_fs_directory_permission(&current,MAY_READ)==-EACCES,"source read denial stays denied");
    permission_error=-EPERM;
    check(na_cpu_fs_directory_permission(&current,MAY_READ)==-EPERM,"native LSM read verdict is retained");
    lookups=0;
    check(na_cpu_fs_directory_permission(&current,MAY_NOT_BLOCK)==-ECHILD && lookups==0,"RCU walk requests ordinary retry");
    lookup_error=-EIO;
    check(na_cpu_fs_directory_permission(&current,MAY_READ)==-EIO,"source directory read lookup failure is never allowed");
    lookup_error=-ENOENT;
    check(na_cpu_fs_directory_permission(&current,MAY_EXEC)==0,"explicit model-only parent remains available");
    snapshot.source_system_root=false; current.i_private=const_cast<char *>("cpu0/cpufreq"); lookups=0;
    check(na_cpu_fs_directory_permission(&current,MAY_EXEC)==0 && lookups==0,"legacy CPU-only scope retains prior semantics");
    std::printf("directory_permission checks=%u failures=%u scope=actual-function-host-boundaries kernel_loaded=false\n",checks,failures);
    return failures?1:0;
}
'''
    args.output.mkdir(parents=True, exist_ok=True)
    fixture = args.output / "directory-permission.cpp"
    fixture.write_text("#include <initializer_list>\n" + prefix + actual + suffix)
    binary = args.output / "directory-permission"
    for label, command in (
        ("compile", ["g++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", str(fixture), "-o", str(binary)]),
        ("run", [str(binary)]),
    ):
        result = subprocess.run(command, capture_output=True, text=True, timeout=120)
        (args.output / (label + ".log")).write_text(result.stdout + result.stderr)
        print(result.stdout + result.stderr, end="", flush=True)
        if result.returncode:
            raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
