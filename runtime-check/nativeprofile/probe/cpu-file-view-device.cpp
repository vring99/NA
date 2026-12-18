// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/file-view.hpp"
#include "cpu_provider.hpp"
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/statfs.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <linux/stat.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <thread>

static unsigned checks=0;
/** Abort a concrete kernel behavior check while RAII retires control sessions. */
static void check(bool ok,const char *name) {++checks;if(!ok)throw std::runtime_error(std::string(name)+" errno="+std::to_string(errno));}
/** Read an actual small immutable stream with ordinary file operations. */
static std::string read_file(const std::string &path) {
    int fd=open(path.c_str(),O_RDONLY|O_CLOEXEC);if(fd<0)return {};std::string out;char buffer[4096];ssize_t n;
    while((n=read(fd,buffer,sizeof(buffer)))>0&&out.size()<65536)out.append(buffer,n);close(fd);return out;
}
/** Resolve the target's actual creation ticks, including its parenthesized comm field. */
static uint64_t ticks(int pid) {
    auto s=read_file("/proc/"+std::to_string(pid)+"/stat");auto at=s.rfind(')');if(at==std::string::npos)return 0;
    const char *p=s.c_str()+at+2;for(int f=3;f<22;++f){while(*p&&*p!=' ')++p;while(*p==' ')++p;}return strtoull(p,nullptr,10);
}
/** Exchange one complete short diagnostic message. */
static void transfer(int fd,void *buffer,size_t size,bool output) {
    ssize_t n=output?send(fd,buffer,size,MSG_NOSIGNAL):recv(fd,buffer,size,MSG_WAITALL);check(n==ssize_t(size),"complete IPC record");
}
struct Result {uint32_t errors=0,differences=0,samples=0,content_errors=0,iterator_errors=0,statx_errors=0,path_errors=0;uint64_t inode=0;};
/** Exercise real pathname, readable FD and O_PATH identity plus independent iterator offsets. */
static Result sample(const std::string &expected) {
    Result out;
    for(int round=0;round<100;++round) {
        struct stat a{},b{},c{};struct statfs x{},y{};
        int fd=open("/proc/cpuinfo",O_RDONLY|O_CLOEXEC),path=open("/proc/cpuinfo",O_PATH|O_CLOEXEC);
        bool ok=fd>=0&&path>=0&&!fstatat(AT_FDCWD,"/proc/cpuinfo",&a,0)&&!fstat(fd,&b)&&!fstat(path,&c)&&!statfs("/proc/cpuinfo",&x)&&!fstatfs(fd,&y);
        if(!ok)++out.errors;
        else {
            ++out.samples;out.inode=a.st_ino;
            out.differences+=a.st_ino!=b.st_ino||a.st_ino!=c.st_ino||a.st_dev!=b.st_dev||a.st_size!=b.st_size||x.f_type!=y.f_type;
            out.content_errors+=read_file("/proc/cpuinfo")!=expected;
            char first[31]{},second[63]{},third[127]{};iovec iov[]={{first,sizeof(first)},{second,sizeof(second)},{third,sizeof(third)}};
            ssize_t n=readv(fd,iov,3);std::string got(first,sizeof(first));got.append(second,sizeof(second));got.append(third,sizeof(third));
            out.iterator_errors+=n!=ssize_t(got.size())||got!=expected.substr(0,got.size());
            char prefix[29]{};n=pread(fd,prefix,sizeof(prefix),0);
            out.iterator_errors+=n!=ssize_t(sizeof(prefix))||std::string(prefix,sizeof(prefix))!=expected.substr(0,sizeof(prefix));
            struct statx sa{},sb{},sc{};
            const auto required=STATX_INO|STATX_SIZE|STATX_TYPE|STATX_MODE;
            bool sx=!syscall(SYS_statx,AT_FDCWD,"/proc/cpuinfo",0,required,&sa)&&
                !syscall(SYS_statx,fd,"",AT_EMPTY_PATH,required,&sb)&&!syscall(SYS_statx,path,"",AT_EMPTY_PATH,required,&sc);
            out.statx_errors+=!sx||(sa.stx_mask&required)!=required||sa.stx_ino!=sb.stx_ino||sa.stx_ino!=sc.stx_ino||
                sa.stx_ino!=uint64_t(a.st_ino)||sa.stx_size!=sb.stx_size||sa.stx_mode!=sb.stx_mode||
                sa.stx_dev_major!=sb.stx_dev_major||sa.stx_dev_minor!=sb.stx_dev_minor;
            char resolved[256]{};const auto link="/proc/self/fd/"+std::to_string(fd);
            n=readlink(link.c_str(),resolved,sizeof(resolved));
            out.path_errors+=n!=ssize_t(strlen("/proc/cpuinfo"))||std::string(resolved,n>0?size_t(n):0)!="/proc/cpuinfo";
            char suffix[23]{};const auto start=expected.size()-sizeof(suffix);
            out.iterator_errors+=pread(fd,suffix,sizeof(suffix),start)!=ssize_t(sizeof(suffix))||
                std::string(suffix,sizeof(suffix))!=expected.substr(start)||pread(fd,suffix,1,expected.size())!=0;
            out.iterator_errors+=lseek(fd,0,SEEK_SET)!=0||read(fd,prefix,sizeof(prefix))!=ssize_t(sizeof(prefix))||
                std::string(prefix,sizeof(prefix))!=expected.substr(0,sizeof(prefix));
            void *mapping=mmap(nullptr,4096,PROT_READ,MAP_PRIVATE,fd,0);
            if(mapping!=MAP_FAILED){++out.iterator_errors;munmap(mapping,4096);}
        }
        if(fd>=0)close(fd);if(path>=0)close(path);
    }
    return out;
}
/** Require malformed kernel protocol requests to fail without staging any rule. */
static void reject_proc_request(int control,int original,int source,uint32_t length,uint32_t version,int error) {
    na_file_view_proc_stream request{version,original,source,length};errno=0;
    check(ioctl(control,NA_FILE_VIEW_ADD_PROC_STREAM,&request)<0&&errno==error,"invalid proc stream request rejected");
}
/** Keep parallel reads on distinct opens in the owner's real thread group. */
static bool concurrent_sample(const std::string &bytes) {
    Result results[4];std::thread workers[4];
    for(unsigned i=0;i<4;++i)workers[i]=std::thread([&,i]{results[i]=sample(bytes);});
    for(auto &worker:workers)worker.join();
    for(const auto &result:results)if(result.samples!=100||result.errors||result.differences||result.content_errors||
        result.iterator_errors||result.statx_errors||result.path_errors)return false;
    return true;
}
/** Retain a real CPU FD across both control retirement and owner exit. */
static void send_fd(int socket,int fd) {
    char b='f',control[CMSG_SPACE(sizeof(int))]{};iovec v{&b,1};msghdr m{};m.msg_iov=&v;m.msg_iovlen=1;m.msg_control=control;m.msg_controllen=sizeof(control);
    auto c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));memcpy(CMSG_DATA(c),&fd,sizeof(fd));check(sendmsg(socket,&m,MSG_NOSIGNAL)==1,"pass observed FD");
}
/** Receive exactly the CPU FD sent by this diagnostic owner. */
static int receive_fd(int socket) {
    char b=0,control[CMSG_SPACE(sizeof(int))]{};iovec v{&b,1};msghdr m{};m.msg_iov=&v;m.msg_iovlen=1;m.msg_control=control;m.msg_controllen=sizeof(control);
    check(recvmsg(socket,&m,MSG_CMSG_CLOEXEC)==1,"receive observed FD");auto c=CMSG_FIRSTHDR(&m);int fd=-1;
    check(c&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(sizeof(int)),"exact observed FD");memcpy(&fd,CMSG_DATA(c),sizeof(fd));return fd;
}

/** Verify the actual new backend with a disposable UID/namespace owner; this is not installed-module acceptance. */
int main(int argc,char **argv) {
    int socket[2]{-1,-1},observed=-1,owner=-1;std::string fixture;
    try {
        check((argc==5||argc==6)&&getuid()==0,"root arguments: UID CPU-file module-name device [installed-prefix]");unsigned uid=strtoul(argv[1],nullptr,10);check(uid>=10000,"ordinary UID");
        auto bytes=read_file(argv[2]),original=read_file("/proc/cpuinfo");check(nativeprofile::valid_cpu_data(bytes)&&!original.empty(),"real CPU streams");
        fixture="/dev/na-cpu-view-fixture-"+std::to_string(getpid());int file=open(fixture.c_str(),O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0644);check(file>=0&&write(file,"original",8)==8,"unique disjoint property fixture");
        check(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,socket),"owner channel");owner=fork();check(owner>=0,"disposable owner");
        if(!owner) {
            close(socket[0]);prctl(PR_SET_PDEATHSIG,SIGKILL);
            if(unshare(CLONE_NEWNS)||mount(nullptr,"/",nullptr,MS_REC|MS_PRIVATE,nullptr)||setgroups(0,nullptr)||setresgid(uid,uid,uid)||setresuid(uid,uid,uid))_exit(80);
            char command='y';transfer(socket[1],&command,1,true);int retained=-1;
            while(recv(socket[1],&command,1,0)==1) {
                if(command=='q')break;
                if(command=='f'){retained=open("/proc/cpuinfo",O_RDONLY|O_CLOEXEC);if(retained<0)_exit(81);send_fd(socket[1],retained);continue;}
                if(command=='t'){char result=concurrent_sample(bytes)?'y':'n';transfer(socket[1],&result,1,true);continue;}
                auto result=sample(command=='a'?bytes:original);
                if(command=='r') {char b[31];if(lseek(retained,0,SEEK_SET)!=0||read(retained,b,sizeof(b))!=sizeof(b)||std::string(b,sizeof(b))!=bytes.substr(0,sizeof(b)))++result.content_errors;}
                if(read_file(fixture)!="replaced")++result.content_errors;
                transfer(socket[1],&result,sizeof(result),true);
            }
            if(retained>=0)close(retained);_exit(0);
        }
        close(socket[1]);socket[1]=-1;char command=0;transfer(socket[0],&command,1,false);check(command=='y',"owner specialized");uint64_t start=ticks(owner);check(start,"live start tick");
        nativeprofile::file_view::Session properties,cpu,duplicate;
        check(properties.bind(owner,uid,start,argv[4])&&properties.add_bytes(file,"replaced")&&properties.commit(),"independent existing property session");
        check(cpu.bind(owner,uid,start,argv[4]),"independent CPU session staging");
        const std::string prefix=argc==6?argv[5]:"ncv_";
        auto source=nativeprofile::cpu_provider_publish(owner,uid,start,bytes,argv[3],prefix);check(!source.empty(),"real owned CPU provider node");
        int provider=open(source.c_str(),O_RDONLY|O_CLOEXEC),canonical=open("/proc/cpuinfo",O_RDONLY|O_CLOEXEC);
        check(provider>=0&&canonical>=0,"open real proc streams");
        reject_proc_request(cpu.descriptor(),canonical,provider,0,NA_FILE_VIEW_VERSION,EINVAL);
        reject_proc_request(cpu.descriptor(),canonical,provider,2U*1024U*1024U+1,NA_FILE_VIEW_VERSION,EINVAL);
        reject_proc_request(cpu.descriptor(),canonical,provider,bytes.size(),NA_FILE_VIEW_VERSION+1,EPROTO);
        reject_proc_request(cpu.descriptor(),-1,provider,bytes.size(),NA_FILE_VIEW_VERSION,EBADF);
        reject_proc_request(cpu.descriptor(),canonical,-1,bytes.size(),NA_FILE_VIEW_VERSION,EBADF);
        reject_proc_request(cpu.descriptor(),canonical,file,bytes.size(),NA_FILE_VIEW_VERSION,EINVAL);
        reject_proc_request(cpu.descriptor(),canonical,canonical,bytes.size(),NA_FILE_VIEW_VERSION,EINVAL);
        check(!cpu.add(canonical,provider)&&errno==EINVAL,"legacy add still rejects procfs");
        check(cpu.add_proc_stream(canonical,provider,bytes.size()),"stage real proc stream");
        check(cpu.commit()&&cpu.healthy()&&properties.healthy(),"two disjoint sessions for exact same owner");
        check(duplicate.bind(owner,uid,start,argv[4])&&duplicate.add_proc_stream(canonical,provider,bytes.size())&&!duplicate.commit()&&errno==EEXIST,"duplicate inode session refused");duplicate.reset();
        command='a';transfer(socket[0],&command,1,true);Result active{};transfer(socket[0],&active,sizeof(active),false);
        check(active.samples==100&&!active.errors&&!active.differences&&!active.content_errors&&!active.iterator_errors&&
            !active.statx_errors&&!active.path_errors,"100 stat statx path and iterator comparisons");
        command='t';transfer(socket[0],&command,1,true);char parallel=0;transfer(socket[0],&parallel,1,false);
        check(parallel=='y'&&cpu.healthy(),"400 concurrent identity and content reads");
        check(read_file("/proc/cpuinfo")==original,"outside reader unchanged");
        command='f';transfer(socket[0],&command,1,true);observed=receive_fd(socket[0]);
        pid_t foreign=fork();check(foreign>=0,"foreign FD reader");if(!foreign){setgroups(0,nullptr);if(setresgid(uid+1,uid+1,uid+1)||setresuid(uid+1,uid+1,uid+1))_exit(82);char b;errno=0;ssize_t n=pread(observed,&b,1,0);_exit(n<0&&errno==EACCES?0:83);}
        int status=0;check(waitpid(foreign,&status,0)==foreign&&WIFEXITED(status)&&WEXITSTATUS(status)==0,"foreign UID cannot read inherited CPU FD");
        cpu.reset();command='r';transfer(socket[0],&command,1,true);Result retired{};transfer(socket[0],&retired,sizeof(retired),false);
        check(retired.samples==100&&!retired.errors&&!retired.differences&&!retired.content_errors&&!retired.iterator_errors&&
            !retired.statx_errors&&!retired.path_errors&&properties.healthy(),"control retirement restores new CPU opens and preserves property session and live FD");
        command='q';transfer(socket[0],&command,1,true);check(waitpid(owner,&status,0)==owner&&WIFEXITED(status)&&WEXITSTATUS(status)==0,"normal owner exit");owner=-1;
        char b;errno=0;ssize_t n=pread(observed,&b,1,0);check(n<0&&(errno==EACCES||errno==EIO),"owner exit revokes inherited CPU FD content");
        check(!properties.healthy(),"exited owner cannot keep property route active");properties.reset();close(observed);observed=-1;close(provider);close(canonical);close(file);unlink(fixture.c_str());fixture.clear();
        printf("cpu_file_view=PASS checks=%u active_samples=%u retired_samples=%u inode=%llu per_read_permissions=verified owner_exit=verified\n",checks,active.samples,retired.samples,(unsigned long long)active.inode);return 0;
    }catch(const std::exception &e) {
        fprintf(stderr,"cpu_file_view=FAIL checks=%u reason=%s\n",checks,e.what());if(owner>0){kill(owner,SIGKILL);waitpid(owner,nullptr,0);}if(observed>=0)close(observed);if(!fixture.empty())unlink(fixture.c_str());return 1;
    }
}
