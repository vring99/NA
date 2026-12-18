"""Exercise the real application CPU readback with blocking I/O and injected failures."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


class CpuReadbackTest(unittest.TestCase):
    """All reference states must be checked, and owned workers must finish before returning."""

    def test_real_readback(self):
        """Run production code against deterministic blocking reads and permission/error controls."""
        source = Path(os.environ.get('NA_CPU_READBACK_SOURCE', ROOT / 'runtime/cpu-sysfs-view.hpp')).read_text(encoding='utf-8')
        marker = "/** Verify the application's actual read and denial semantics, including empty files and genuinely absent nodes. */"
        implementation = source.split(marker, 1)[1].rsplit('} // namespace nativeprofile', 1)[0]
        fixture = r'''
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <pthread.h>
#include <set>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
struct CpuSysfsNode { std::string path,value; bool readable; };
struct Profile { std::vector<CpuSysfsNode> cpu_sysfs; std::set<std::string> cpu_sysfs_missing; };
struct File { std::string bytes; bool readable; };
struct Opened { std::string path; size_t offset=0; bool interrupted=false; };
std::map<std::string,File> files;
std::map<int,Opened> opened;
std::set<std::string> attempts,missing_attempts;
std::mutex lock;
std::atomic<int> reading{0}, peak{0}, alive{0};
int next_fd=10,denied_error=EACCES,missing_error=ENOENT,reads=0,created=0,joined=0,create_limit=3;
bool flags_ok=true,slow=false,interrupt_read=false;
std::string read_error_path;
int checks=0,failures=0;
/** Record every contract failure so a passing process cannot conceal an earlier failure. */
void check(bool condition,const char *message) { ++checks;if(!condition){++failures;std::fprintf(stderr,"FAIL %s\n",message);} }
/** Keep ordinary path names but replace kernel I/O with controlled file states. */
int fixture_open(const char *path,int flags,...) {
    std::lock_guard<std::mutex> guard(lock);
    const std::string prefix="/sys/devices/system/cpu/";
    if(std::string(path).rfind(prefix,0)!=0){errno=EINVAL;return -1;}
    const std::string name=std::string(path).substr(prefix.size());
    attempts.insert(name);flags_ok &= (flags&O_NOFOLLOW)&&(flags&O_CLOEXEC)&&!(flags&O_WRONLY)&&!(flags&O_RDWR);
    auto file=files.find(name);
    if(file==files.end()){errno=ENOENT;return -1;}
    if(!file->second.readable){errno=denied_error;return -1;}
    int fd=next_fd++;opened.emplace(fd,Opened{name});return fd;
}
/** Make each read independently blocking so serial I/O cannot pass the concurrency contract. */
ssize_t fixture_read(int fd,void *buffer,size_t size) {
    const int current=++reading;
    int previous=peak.load();while(previous<current&&!peak.compare_exchange_weak(previous,current)){}
    if(slow) usleep(1000);
    std::lock_guard<std::mutex> guard(lock);--reading;++reads;
    auto item=opened.find(fd);if(item==opened.end()){errno=EBADF;return -1;}
    auto &record=item->second;
    if(interrupt_read&&!record.interrupted){record.interrupted=true;errno=EINTR;return -1;}
    if(record.path==read_error_path){errno=EIO;return -1;}
    const auto &bytes=files.at(record.path).bytes;
    const size_t count=std::min(size,bytes.size()-record.offset);
    memcpy(buffer,bytes.data()+record.offset,count);record.offset+=count;return count;
}
/** Track ownership of every opened descriptor across successful and failed reads. */
int fixture_close(int fd) { std::lock_guard<std::mutex> guard(lock);return opened.erase(fd)==1?0:-1; }
/** Distinguish real absence from another lookup error. */
int fixture_lstat(const char *path,struct stat *) {
    std::lock_guard<std::mutex> guard(lock);
    const std::string prefix="/sys/devices/system/cpu/";
    std::string name=std::string(path).substr(prefix.size());missing_attempts.insert(name);
    if(files.count(name)) return 0;
    errno=missing_error;return -1;
}
struct Start { void *(*run)(void *);void *argument; };
/** Observe only the verifier's own thread lifetime; never change its I/O decisions. */
void *start_worker(void *data) { Start start=*static_cast<Start *>(data);delete static_cast<Start *>(data);++alive;void *result=start.run(start.argument);--alive;return result; }
/** Inject thread resource exhaustion and preserve the ordinary pthread return contract. */
int fixture_create(pthread_t *thread,const pthread_attr_t *attr,void *(*run)(void *),void *data) {
    if(created>=create_limit) return EAGAIN;
    auto *start=new Start{run,data};int result=::pthread_create(thread,attr,start_worker,start);
    if(result) delete start;else ++created;
    return result;
}
/** Count completed joins before allowing the verifier's stack-backed state to disappear. */
int fixture_join(pthread_t thread,void **value) { int result=::pthread_join(thread,value);if(!result)++joined;return result; }
#define open fixture_open
#define read fixture_read
#define close fixture_close
#define lstat fixture_lstat
#define pthread_create fixture_create
#define pthread_join fixture_join
namespace nativeprofile {
''' + implementation + r'''
}
#undef open
#undef read
#undef close
#undef lstat
#undef pthread_create
#undef pthread_join
/** Create the same 125/41/8 workload as the real reference without substituting success for any I/O. */
Profile reset() {
    files.clear();opened.clear();attempts.clear();missing_attempts.clear();next_fd=10;denied_error=EACCES;missing_error=ENOENT;
    reads=created=joined=0;create_limit=3;flags_ok=true;slow=false;interrupt_read=false;read_error_path.clear();reading=peak=alive=0;
    Profile profile;
    for(int i=0;i<166;++i){std::string path="node"+std::to_string(i),bytes=i==0?"":"value-"+std::to_string(i)+"\n";bool readable=i<125;
        profile.cpu_sysfs.push_back({path,readable?bytes:"",readable});files.emplace(path,File{bytes,readable});}
    for(int i=0;i<8;++i)profile.cpu_sysfs_missing.insert("missing"+std::to_string(i));
    return profile;
}
/** Require returned results to own no live worker, descriptor, or unjoined thread. */
void finished() {check(opened.empty(),"all read descriptors closed");check(alive==0,"owned workers stopped");check(created==joined,"all created workers joined");}
/** Test the actual call pattern, full states and failure paths including resource exhaustion. */
int main() {
    Profile p=reset();slow=true;check(nativeprofile::verify_cpu_sysfs(p),"complete reference succeeds");
    check(attempts.size()==166,"all readable and denied nodes opened");check(missing_attempts.size()==8,"all absent nodes checked");
    check(flags_ok,"ordinary read-only nofollow descriptors");check(peak>=2,"independent blocking CPU reads overlap");check(peak<=4,"readback concurrency bounded at four");finished();
    p=reset();interrupt_read=true;check(nativeprofile::verify_cpu_sysfs(p),"interrupted reads retry");finished();
    p=reset();denied_error=EPERM;check(nativeprofile::verify_cpu_sysfs(p),"permission denial preserved");finished();
    p=reset();denied_error=ENOENT;check(!nativeprofile::verify_cpu_sysfs(p),"absence cannot replace denied node");finished();
    p=reset();files["node124"].bytes="wrong";check(!nativeprofile::verify_cpu_sysfs(p),"late content mismatch rejected");finished();
    p=reset();read_error_path="node17";check(!nativeprofile::verify_cpu_sysfs(p),"read I/O error rejected");finished();
    p=reset();files["node0"].bytes="unexpected";check(!nativeprofile::verify_cpu_sysfs(p),"zero-length reference checked");finished();
    p=reset();files["node3"].bytes=std::string(9000,'x');check(!nativeprofile::verify_cpu_sysfs(p),"oversized data rejected");finished();
    p=reset();files.erase("node80");check(!nativeprofile::verify_cpu_sysfs(p),"readable node must exist");finished();
    p=reset();files["missing7"]={"",true};check(!nativeprofile::verify_cpu_sysfs(p),"last expected missing node must remain absent");finished();
    p=reset();missing_error=ENOTDIR;check(!nativeprofile::verify_cpu_sysfs(p),"lookup failure cannot replace absence");finished();
    p=reset();create_limit=0;check(nativeprofile::verify_cpu_sysfs(p),"thread exhaustion falls back to complete serial verification");check(attempts.size()==166&&missing_attempts.size()==8,"fallback checks every state");finished();
    p=reset();create_limit=1;slow=true;check(nativeprofile::verify_cpu_sysfs(p),"partial thread exhaustion preserves result");finished();
    p=reset();p.cpu_sysfs.clear();p.cpu_sysfs_missing.clear();check(nativeprofile::verify_cpu_sysfs(p),"empty reference completes");finished();
    std::printf("CPU readback checks=%d failures=%d\n",checks,failures);return failures?1:0;
}
'''
        compiler = shutil.which('g++') or shutil.which('clang++')
        self.assertIsNotNone(compiler, 'A C++17 host compiler is required')
        with tempfile.TemporaryDirectory(prefix='na-cpu-readback-') as directory:
            path = Path(directory)
            source_file, executable = path / 'fixture.cpp', path / ('fixture.exe' if os.name == 'nt' else 'fixture')
            source_file.write_text(fixture, encoding='utf-8')
            built = subprocess.run([compiler, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread', str(source_file), '-o', str(executable)], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            result = subprocess.run([str(executable)], capture_output=True, text=True, timeout=20)
            print(result.stdout, end='')
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
