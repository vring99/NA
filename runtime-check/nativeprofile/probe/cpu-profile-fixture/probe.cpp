#include <jni.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <cerrno>
#include <algorithm>
#include <string>
#include <vector>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sstream>
#include <cstdint>

/** Quote only observed bytes for the JSON transport without changing their original text. */
static std::string quote(const std::string &value) {
    static const char hex[]="0123456789abcdef";
    std::string out="\"";
    for (unsigned char byte:value) {
        if (byte=='"' || byte=='\\') { out+='\\'; out+=byte; }
        else if (byte<32) { out+="\\u00"; out+=hex[byte>>4]; out+=hex[byte&15]; }
        else out+=byte;
    }
    return out+'"';
}

/** Read a small opened observation, preserving errno and never substituting expected or privileged bytes. */
static std::string read_opened(int fd) {
    if (fd<0) return "{\"state\":\"error\",\"errno\":"+std::to_string(errno)+"}";
    std::string value;
    int failure=0;
    char buffer[256];
    for (;;) {
        ssize_t count=read(fd,buffer,sizeof(buffer));
        if (count<0 && errno==EINTR) continue;
        if (count<0) { failure=errno; break; }
        if (!count) break;
        value.append(buffer,size_t(count));
        if (value.size()>65536) { failure=EFBIG; break; }
    }
    struct stat info{};
    int metadata=fstat(fd,&info);
    close(fd);
    if (failure) return "{\"state\":\"error\",\"errno\":"+std::to_string(failure)+"}";
    return "{\"state\":\"ok\",\"value\":"+quote(value)+",\"fstat_result\":"+std::to_string(metadata)+
        ",\"inode\":"+std::to_string(info.st_ino)+",\"owner_uid\":"+std::to_string(info.st_uid)+
        ",\"mode\":"+std::to_string(info.st_mode)+"}";
}

/** Enumerate actual directories with bounded progress, reporting duplicate or unbounded source cursors as failures. */
static std::string directory(const std::string &path) {
    DIR *stream=opendir(path.c_str());
    if (!stream) return "{\"state\":\"error\",\"errno\":"+std::to_string(errno)+"}";
    std::vector<std::string> names;
    errno=0;
    while (dirent *entry=readdir(stream)) {
        if (std::string(entry->d_name)!="." && std::string(entry->d_name)!="..") {
            const std::string name(entry->d_name);
            if (names.size()>=8192 || std::find(names.begin(),names.end(),name)!=names.end()) {
                closedir(stream);
                return "{\"state\":\"error\",\"errno\":"+std::to_string(ELOOP)+",\"detail\":\"directory cursor repeated or exceeded observation limit\"}";
            }
            names.push_back(name);
        }
    }
    int failure=errno;
    closedir(stream);
    if (failure) return "{\"state\":\"error\",\"errno\":"+std::to_string(failure)+"}";
    std::sort(names.begin(),names.end());
    std::string result="{\"state\":\"ok\",\"entries\":[";
    for (size_t index=0;index<names.size();++index) {
        if (index) result+=",";
        result+=quote(names[index]);
    }
    return result+"]}";
}

/** Record native lookup errors independently of content reads, including no-follow and directory-relative queries. */
static std::string metadata_at(const std::string &path, int parent) {
    struct stat info{};
    int result=stat(path.c_str(),&info);
    int error=result<0?errno:0;
    std::string out="{\"stat\":{\"result\":"+std::to_string(result)+",\"errno\":"+std::to_string(error)+"}";
    result=lstat(path.c_str(),&info);
    error=result<0?errno:0;
    out+=",\"lstat\":{\"result\":"+std::to_string(result)+",\"errno\":"+std::to_string(error)+"}";
    if (parent>=0) {
        result=fstatat(parent,path.substr(path.find_last_of('/')+1).c_str(),&info,AT_SYMLINK_NOFOLLOW);
        error=result<0?errno:0;
        out+=",\"relative_fstatat\":{\"result\":"+std::to_string(result)+",\"errno\":"+std::to_string(error)+"}";
    }
    return out+"}";
}

/** Measure partial reads, seek, positional reads and a real user-buffer fault on an unconfigured native sysfs leaf. */
static std::string source_read_semantics() {
    const char *path="/sys/devices/system/cpu/cpu0/topology/package_cpus_list";
    int fd=open(path,O_RDONLY|O_CLOEXEC);
    if (fd<0) return "{\"path\":"+quote(path)+",\"open_errno\":"+std::to_string(errno)+"}";
    char bytes[4096]{};
    ssize_t count=pread(fd,bytes,sizeof(bytes),0);
    int error=count<0?errno:0;
    std::string full=count>0?std::string(bytes,size_t(count)):std::string();
    std::string out="{\"path\":"+quote(path)+",\"pread_count\":"+std::to_string(count)+
        ",\"pread_errno\":"+std::to_string(error)+",\"pread_value\":"+quote(full);
    ssize_t first=read(fd,bytes,1);
    error=first<0?errno:0;
    std::string segmented=first>0?std::string(bytes,size_t(first)):std::string();
    ssize_t rest=read(fd,bytes,sizeof(bytes));
    int rest_error=rest<0?errno:0;
    if (rest>0) segmented.append(bytes,size_t(rest));
    out+=",\"first_count\":"+std::to_string(first)+",\"first_errno\":"+std::to_string(error)+
        ",\"rest_count\":"+std::to_string(rest)+",\"rest_errno\":"+std::to_string(rest_error)+
        ",\"segmented_value\":"+quote(segmented);
    off_t seek=lseek(fd,0,SEEK_SET);
    int seek_error=seek<0?errno:0;
    ssize_t fault=static_cast<ssize_t>(syscall(SYS_read,fd,reinterpret_cast<void *>(uintptr_t(1)),1));
    int fault_error=fault<0?errno:0;
    off_t after=lseek(fd,0,SEEK_CUR);
    out+=",\"rewind_result\":"+std::to_string(seek)+",\"rewind_errno\":"+std::to_string(seek_error)+
        ",\"fault_result\":"+std::to_string(fault)+",\"fault_errno\":"+std::to_string(fault_error)+
        ",\"offset_after_fault\":"+std::to_string(after);
    close(fd);
    return out+"}";
}

/** Convert an observed unsigned capability mask to a lossless hexadecimal value. */
static std::string hexadecimal(unsigned long value) {
    std::ostringstream stream;
    stream << "0x" << std::hex << value;
    return stream.str();
}

/** Preserve kernel auxiliary-vector entries independently of the libc getauxval call. */
static std::string capabilities() {
    std::string result="{\"libc\":{";
    bool first=true;
    for (unsigned long key : {static_cast<unsigned long>(AT_HWCAP), static_cast<unsigned long>(AT_HWCAP2)}) {
        errno=0;
        unsigned long value=getauxval(key);
        int error=errno;
        if (!first) result+=",";
        first=false;
        result+=quote(key==AT_HWCAP?"AT_HWCAP":"AT_HWCAP2")+":{\"value\":"+quote(hexadecimal(value))+",\"errno\":"+std::to_string(error)+"}";
    }
    result+="},\"kernel_auxv\":{";
    int fd=open("/proc/self/auxv",O_RDONLY|O_CLOEXEC);
    int failure=fd<0?errno:0;
    unsigned long pair[2];
    bool entry_first=true;
    if (fd>=0) {
        for (unsigned count=0; count<128; ++count) {
            ssize_t amount=read(fd,pair,sizeof(pair));
            if (amount<0 && errno==EINTR) { --count; continue; }
            if (amount!=sizeof(pair)) { if (amount<0) failure=errno; break; }
            if (pair[0]==AT_NULL) break;
            if (pair[0]!=AT_HWCAP && pair[0]!=AT_HWCAP2) continue;
            if (!entry_first) result+=",";
            entry_first=false;
            result+=quote(pair[0]==AT_HWCAP?"AT_HWCAP":"AT_HWCAP2")+":"+quote(hexadecimal(pair[1]));
        }
        close(fd);
    }
    result+="},\"kernel_auxv_errno\":"+std::to_string(failure);
    errno=0;
    int sve=prctl(51,0,0,0,0);
    int sve_error=sve<0?errno:0;
    result+=",\"sve_prctl\":{\"result\":"+std::to_string(sve)+",\"errno\":"+std::to_string(sve_error)+"}}";
    return result;
}

/** Measure supplied paths using the actual JNI caller, preserving every independent route and directory result. */
extern "C" JNIEXPORT jstring JNICALL
Java_io_nativeprofile_cpuprofilefixture_ProfileProbe_nativeMeasurements(JNIEnv *env,jclass,jobjectArray paths,jobjectArray directories) {
    std::string result="{\"native_uid\":"+std::to_string(getuid())+",\"native_euid\":"+std::to_string(geteuid())+
        ",\"native_gid\":"+std::to_string(getgid())+",\"native_pid\":"+std::to_string(getpid())+
        ",\"pointer_bytes\":"+std::to_string(sizeof(void *))+",\"selinux\":"+read_opened(open("/proc/self/attr/current",O_RDONLY|O_CLOEXEC))+
        ",\"capabilities\":"+capabilities()+",\"files\":{";
    jsize count=env->GetArrayLength(paths);
    for (jsize index=0; index<count; ++index) {
        auto text=static_cast<jstring>(env->GetObjectArrayElement(paths,index));
        const char *raw=env->GetStringUTFChars(text,nullptr);
        if (!raw) return nullptr;
        std::string path(raw);
        env->ReleaseStringUTFChars(text,raw);
        env->DeleteLocalRef(text);
        if (index) result+=",";
        result+=quote(path)+":{\"libc\":"+read_opened(open(path.c_str(),O_RDONLY|O_CLOEXEC));
        result+=",\"syscall\":"+read_opened(static_cast<int>(syscall(SYS_openat,AT_FDCWD,path.c_str(),O_RDONLY|O_CLOEXEC,0)));
        size_t slash=path.find_last_of('/');
        int parent=open(path.substr(0,slash).c_str(),O_PATH|O_DIRECTORY|O_CLOEXEC);
        int error=parent<0?errno:0;
        if (parent<0) errno=error;
        int fd=parent<0?-1:openat(parent,path.substr(slash+1).c_str(),O_RDONLY|O_CLOEXEC);
        result+=",\"relative_openat\":"+read_opened(fd)+",\"metadata\":"+metadata_at(path,parent)+"}";
        if (parent>=0) close(parent);
    }
    result+="},\"directories\":{";
    count=env->GetArrayLength(directories);
    for (jsize index=0; index<count; ++index) {
        auto text=static_cast<jstring>(env->GetObjectArrayElement(directories,index));
        const char *raw=env->GetStringUTFChars(text,nullptr);
        if (!raw) return nullptr;
        std::string path(raw);
        env->ReleaseStringUTFChars(text,raw);
        env->DeleteLocalRef(text);
        if (index) result+=",";
        result+=quote(path)+":"+directory(path);
    }
    result+="},\"source_read_semantics\":"+source_read_semantics()+"}";
    return env->NewStringUTF(result.c_str());
}
