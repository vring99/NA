"""Exercise the production listener factory with SELinux-context and FD syscall spies."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


# Extract exact production method bodies, keeping their real failure and cleanup decisions.
def method(source, signature):
    start = source.index(signature)
    end = source.index("{", start) + 1
    depth = 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


class SocketLabelTest(unittest.TestCase):
    """Use dedicated labels when available and preserve existing-policy root IPC without new grants."""

    # Lock down the category-bearing app compatibility and prohibit generic root socket grants.
    def test_policy_keeps_trust_on_the_na_endpoint(self):
        policy = (ROOT / "module/sepolicy.rule").read_text(encoding="utf-8")
        rules = [line.strip() for line in policy.splitlines() if line.strip() and not line.startswith("#")]
        self.assertIn("typeattribute nativeprofile_init_socket mlstrustedsubject", rules)
        self.assertIn("allow appdomain nativeprofile_init_socket unix_stream_socket connectto", rules)
        self.assertIn("allow app_zygote nativeprofile_init_socket unix_stream_socket connectto", rules)
        for line in rules:
            self.assertFalse(line.startswith("permissive "), line)
            self.assertFalse(line.startswith("allow appdomain su "), line)
            self.assertFalse(line.startswith("allow appdomain ksu "), line)
            self.assertFalse(line.startswith("typeattribute appdomain mlstrusted"), line)

    # Compile real listener creation with exact-context checks instead of mocking the whole transport.
    def test_listener_label_and_cleanup(self):
        source = (ROOT / "runtime/initialization-channel.hpp").read_text(encoding="utf-8")
        helpers = "\n".join(method(source, signature) for signature in (
            "static bool write_socket_context(", "static int create_listener_socket(",
        ) if signature in source)
        prepare = method(source, "bool prepare(ReconnectTicket &ticket)")
        fixture = r'''
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
using ssize_t = long long;
constexpr int O_RDONLY=0, O_WRONLY=1, O_CLOEXEC=2;
constexpr int AF_UNIX=1, SOCK_STREAM=1, SOCK_CLOEXEC=2, SOCK_NONBLOCK=4;
struct sockaddr {int family;};
struct sockaddr_un {int sun_family;char sun_path[108];};
std::string context, original;
int opened=0, closed=0, created=0, writes=0, bind_calls=0;
int fail_read=0, fail_write=0, fail_socket=0, write_error=EACCES;
unsigned caller_uid=0;
bool native_endpoint_allowed=false;
std::vector<int> closed_fds;
unsigned geteuid(){return caller_uid;}
int open(const char* name,int) {
    if (strcmp(name,"/proc/thread-self/attr/sockcreate")) std::abort();
    return 100+(++opened);
}
ssize_t read(int,void* value,size_t size) {
    if(fail_read){errno=EACCES;return -1;}
    const size_t count=context.size()<size?context.size():size;
    memcpy(value,context.data(),count);return count;
}
ssize_t write(int,const void* value,size_t size) {
    ++writes;
    if(writes==fail_write){errno=write_error;return -1;}
    context=size?std::string(static_cast<const char*>(value)):"";
    return size;
}
int close(int fd){++closed;closed_fds.push_back(fd);return 0;}
int socket(int,int,int){
    ++created;
    if(fail_socket){errno=EMFILE;return -1;}
    if(context!="u:object_r:nativeprofile_init_socket:s0" &&
       !(native_endpoint_allowed&&context.empty())){errno=EACCES;return -1;}
    return 77;
}
int bind(int,const sockaddr*,size_t){++bind_calls;return 0;}
int listen(int,int){return 0;}
struct ReconnectTicket {int server_pid=0;unsigned char address[24]{},secret[32]{};};
int getpid(){return 321;}
struct Listener {
    int listener_=-1;bool consumed_=false;
    static bool random_bytes(void*,size_t){return true;}
    static sockaddr_un address(const ReconnectTicket&){return {};}
    void close(){if(listener_>=0){::close(listener_);listener_=-1;}}
''' + helpers + "\n" + prepare + r'''
};
void reset(const char* old=""){
    context=original=old;opened=closed=created=writes=bind_calls=0;
    fail_read=fail_write=fail_socket=0;write_error=EACCES;caller_uid=0;
    native_endpoint_allowed=false;closed_fds.clear();errno=0;
}
void check(bool condition,const char* label){
    if(!condition){fprintf(stderr,"FAIL %s errno=%d\n",label,errno);std::exit(1);}
}
int main(){
    ReconnectTicket ticket;
    reset();{
      Listener listener;
      check(listener.prepare(ticket),"default-root listener gets NA-only socket label");
      check(context.empty()&&writes==2,"default thread label restored before bind/listen");
      check(created==1&&bind_calls==1,"exactly one labeled listener created");
      listener.close();check(closed==opened+1,"listener and attribute FDs close");
    }
    reset("u:r:su:s0");{
      Listener listener;
      check(listener.prepare(ticket),"su-created listener works without exposing su sockets");
      check(context==original,"preexisting thread socket label preserved");listener.close();
    }
    reset();fail_read=1;{
      Listener listener;check(!listener.prepare(ticket),"context read failure stays closed");
      check(!created&&!writes&&closed==opened,"read failure creates no listener or label mutation");
    }
    reset();fail_write=1;{
      Listener listener;check(!listener.prepare(ticket),"label refusal stays closed");
      check(!created&&context.empty()&&closed==opened,"label refusal cannot fall back to root label");
    }
    reset();fail_write=1;write_error=EINVAL;native_endpoint_allowed=true;{
      Listener listener;
      check(listener.prepare(ticket),"missing dedicated type can use existing-policy native endpoint");
      check(context.empty()&&writes==2&&created==1&&bind_calls==1,"restore default before native endpoint creation");
      listener.close();check(closed==opened+1,"native endpoint and attribute descriptors close");
    }
    reset();fail_write=1;write_error=EINVAL;{
      Listener listener;check(!listener.prepare(ticket),"native endpoint refusal stays closed");
      check(context.empty()&&writes==2&&!bind_calls,"no policy or label fallback after native refusal");
    }
    reset("u:r:su:s0");fail_write=1;write_error=EINVAL;native_endpoint_allowed=true;{
      Listener listener;check(!listener.prepare(ticket),"explicit prior socket override forbids native fallback");
      check(context==original&&!created,"explicit socket override restored without publishing");
    }
    reset();caller_uid=10303;{
      Listener listener;check(!listener.prepare(ticket),"non-root caller cannot create initialization listener");
      check(!opened&&!created&&errno==EPERM,"root guard fails before label or descriptor changes");
    }
    reset();fail_socket=1;{
      Listener listener;check(!listener.prepare(ticket),"socket failure stays closed");
      check(context.empty()&&writes==2&&errno==EMFILE,"socket failure restores label and original errno");
    }
    reset();fail_write=2;{
      Listener listener;check(!listener.prepare(ticket),"restore refusal never publishes listener");
      check(!bind_calls&&listener.listener_==-1&&closed==opened+1,"restore failure closes created socket before bind");
    }
    reset();context.assign(4096,'x');{
      Listener listener;check(!listener.prepare(ticket),"oversized prior context is not truncated");
      check(!writes&&!created,"oversized context changes nothing");
    }
    std::puts("PASS production listener labeling, exact restoration and FD cleanup");
}
'''
        compiler = shutil.which("g++") or r"D:\mingw64\bin\g++.exe"
        with tempfile.TemporaryDirectory(prefix="na-init-label-") as temporary:
            folder = Path(temporary)
            file = folder / "fixture.cpp"
            binary = folder / "fixture.exe"
            file.write_text(fixture, encoding="utf-8")
            built = subprocess.run([compiler, "-std=c++17", "-O0", "-static", str(file), "-o", str(binary)],
                                   capture_output=True, timeout=90)
            self.assertEqual(built.returncode, 0, built.stderr.decode(errors="replace"))
            result = subprocess.run([str(binary)], capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            print(result.stdout.decode())


if __name__ == "__main__":
    unittest.main()
