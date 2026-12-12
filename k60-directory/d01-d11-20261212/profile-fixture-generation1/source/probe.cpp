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

/** Enumerate actual CPU identification directories under this caller's DAC and SELinux identity. */
static std::string directory(const std::string &path) {
    DIR *stream=opendir(path.c_str());
    if (!stream) return "{\"state\":\"error\",\"errno\":"+std::to_string(errno)+"}";
    std::vector<std::string> names;
    errno=0;
    while (dirent *entry=readdir(stream)) {
        if (std::string(entry->d_name)!="." && std::string(entry->d_name)!="..") names.emplace_back(entry->d_name);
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
        int parent=open(path.substr(0,slash).c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        int error=parent<0?errno:0;
        if (parent<0) errno=error;
        int fd=parent<0?-1:openat(parent,path.substr(slash+1).c_str(),O_RDONLY|O_CLOEXEC);
        result+=",\"relative_openat\":"+read_opened(fd)+"}";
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
    result+="}}";
    return env->NewStringUTF(result.c_str());
}
