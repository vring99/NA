"""Exercise the production state fingerprint with mutable file bytes and POSIX boundary observations."""
import argparse
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def declaration(source, signature):
    """Extract the production declaration without substituting its guard or fingerprint logic."""
    start = source.index(signature)
    end = source.index('{', start) + 1
    depth = 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]


def main():
    """Compile a host-only state fixture; no installed state or cryptographic primitive is exercised."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--compiler', default='D:/mingw64/bin/g++.exe')
    args = parser.parse_args()
    output = args.output.resolve()
    if output.drive.lower() != 'e:':
        raise ValueError('Use E:/codex-store for fixture outputs')
    output.mkdir(parents=True, exist_ok=False)
    source = (ROOT / 'runtime/initialization_session.hpp').read_text(encoding='utf-8')
    code = r'''
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <cstdint>
#include <cstdio>
#include <map>
#include <string>
#include <utility>
#define stat FixtureStat
struct Stamp {long tv_sec=1,tv_nsec=0;};
struct stat {
    unsigned st_mode=0100600,st_uid=0,st_gid=0;
    int st_dev=1,st_ino=1;
    int64_t st_size=0;
    Stamp st_mtim,st_ctim;
};
struct File {std::string bytes;unsigned mode=0100600,uid=0;};
std::map<std::string,File> files;
std::map<int,std::pair<std::string,size_t>> descriptors;
int next_fd=10,read_error=0;bool raced=false;
constexpr int O_RDONLY=0,O_CLOEXEC=1,O_NOFOLLOW=2,O_NONBLOCK=4,O_DIRECTORY=8;
#define S_ISREG(mode) (((mode)&0170000)==0100000)
#define S_ISDIR(mode) (((mode)&0170000)==0040000)
/** Open a fixture observation only; no path is sent to the host filesystem. */
int open(const char*,int){int fd=next_fd++;descriptors[fd]={"",0};return fd;}
/** Resolve one named fixture file while modeling missing-file and no-follow behavior. */
int openat(int,const char* name,int){
    auto found=files.find(name);if(found==files.end()){errno=ENOENT;return -1;}
    if((found->second.mode&0170000)==0120000){errno=ELOOP;return -1;}
    int fd=next_fd++;descriptors[fd]={name,0};return fd;
}
/** Supply mutable metadata, including the race check after reading. */
int fstat(int fd,struct stat* info){
    auto& d=descriptors.at(fd);*info={};
    if(d.first.empty()){info->st_mode=0040700;return 0;}
    const auto& file=files.at(d.first);info->st_mode=file.mode;info->st_uid=file.uid;info->st_size=file.bytes.size();
    if(raced&&d.second)++info->st_ctim.tv_nsec;
    return 0;
}
/** Deliver exact fixture bytes; metadata remains separately observable. */
int64_t read(int fd,void* buffer,size_t size){
    if(read_error){errno=read_error;read_error=0;return -1;}
    auto& d=descriptors.at(fd);const auto& bytes=files.at(d.first).bytes;
    auto count=std::min(size,bytes.size()-d.second);std::memcpy(buffer,bytes.data()+d.second,count);d.second+=count;return count;
}
/** Observe descriptor release on every production path. */
int close(int fd){descriptors.erase(fd);return 0;}
namespace nativeprofile::auth {
struct WipeString {/** Preserve the production scope interface without retaining device keys. */ explicit WipeString(std::string&) {}};
/** Map distinct state bytes to stable unique labels; this is an oracle, not a SHA-256 implementation or test. */
std::string sha256(const std::string& text){
    static std::map<std::string,std::string> labels;
    auto found=labels.find(text);if(found!=labels.end())return found->second;
    auto number=std::to_string(labels.size()+1);return labels[text]=std::string(64-number.size(),'0')+number;
}
}
namespace nativeprofile::initialization {
''' + declaration(source, 'inline bool append_file(') + '\n' + declaration(source, 'inline bool capture_state(') + r'''
}
int checks=0,failures=0;
/** Accumulate all independently checked state and rejection invariants. */
void check(bool value,const char* name){++checks;if(!value){++failures;std::printf("FAIL %s\n",name);}}
/** Compare production fingerprints across manual-file lifecycle changes and protected-state failures. */
int main(){
    using nativeprofile::initialization::capture_state;
    files["config.enc"]={"ciphertext"};files["config.key"]={std::string(32,'k')};
    std::string original,current,added;
    check(capture_state("fixture",original)&&original.size()==64,"missing supplement leaves protected state readable");
    check(capture_state("fixture",current)&&current==original,"stable original fingerprints are reusable");
    files["packages.conf"]={"com.test=profile_a"};
    check(capture_state("fixture",added)&&added!=original,"creating manual file invalidates cached state");
    check(capture_state("fixture",current)&&current==added,"unchanged supplement retains the same generation");
    files["packages.conf"].bytes="com.test=profile_b";
    check(capture_state("fixture",current)&&current!=added,"same-length manual edit changes state without relying on mtime");
    files["packages.conf"].bytes="";
    check(capture_state("fixture",current)&&current!=original,"an empty manual file is permitted and distinct from absence");
    files.erase("packages.conf");
    check(capture_state("fixture",current)&&current==original,"deleting manual file restores built-in generation");
    for(unsigned mode:{0100644u,0120600u,0040700u}){
        files["packages.conf"]={"com.test=profile_a",mode};
        check(capture_state("fixture",current),"unsafe optional manual file cannot make built-ins unreadable");
    }
    files["packages.conf"]={"com.test=profile_a",0100600,10000};
    check(capture_state("fixture",current),"nonroot supplement does not invalidate built-in state");
    files["packages.conf"]={std::string(65537,'x')};
    check(capture_state("fixture",current),"oversized optional supplement is ignored");
    files.erase("packages.conf");files["overrides.enc"]={""};
    check(!capture_state("fixture",current),"empty encrypted override still fails closed");
    files.erase("overrides.enc");files["config.key"].bytes="";
    check(!capture_state("fixture",current),"empty key remains forbidden");
    files["config.key"].bytes=std::string(31,'k');
    check(!capture_state("fixture",current),"wrong key length remains forbidden");
    files["config.key"]={std::string(32,'k'),0100644};
    check(!capture_state("fixture",current),"public key permissions remain forbidden");
    files["config.key"]={std::string(32,'k')};files["config.enc"].mode=0120600;
    check(!capture_state("fixture",current),"ciphertext symlink remains forbidden");
    files["config.enc"].mode=0100600;read_error=EIO;
    check(!capture_state("fixture",current),"encrypted read failures remain fatal");
    read_error=EINTR;
    check(capture_state("fixture",current)&&current==original,"interrupted reads preserve the original retry behavior");
    raced=true;check(!capture_state("fixture",current),"changed encrypted metadata rejects a raced snapshot");
    raced=false;files.erase("config.enc");
    check(!capture_state("fixture",current),"missing required ciphertext remains fatal");
    check(descriptors.empty(),"all descriptors are released on success and failure");
    std::printf("checks=%d failures=%d\n",checks,failures);return failures?1:0;
}
'''
    fixture, binary = output / 'state-host.cpp', output / 'state-host.exe'
    fixture.write_text(code, encoding='utf-8')
    build = subprocess.run([args.compiler, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-static', str(fixture), '-o', str(binary)],
                           capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=90)
    (output / 'compile.log').write_text(build.stdout + build.stderr, encoding='utf-8')
    if build.returncode:
        raise RuntimeError(build.stderr)
    result = subprocess.run([str(binary)], capture_output=True, text=True, encoding='utf-8', timeout=15)
    (output / 'execution.log').write_text(result.stdout + result.stderr, encoding='utf-8')
    print(result.stdout, end='')
    if result.returncode:
        raise RuntimeError(result.stderr or 'State fixture failed')


if __name__ == '__main__':
    main()
