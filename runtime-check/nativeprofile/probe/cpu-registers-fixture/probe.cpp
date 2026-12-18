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
        if (value.size()>1024) { failure=EFBIG; break; }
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

/** Report libc, direct syscall and directory-relative openat measurements from the actual JNI process. */
extern "C" JNIEXPORT jstring JNICALL
Java_io_nativeprofile_cpuregfixture_RegisterProbe_nativeMeasurements(JNIEnv *env,jclass) {
    const std::string root="/sys/devices/system/cpu";
    int relative=open(root.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    int root_error=relative<0?errno:0;
    std::string result="{\"native_uid\":"+std::to_string(getuid())+",\"native_euid\":"+std::to_string(geteuid())+
        ",\"native_gid\":"+std::to_string(getgid())+",\"native_pid\":"+std::to_string(getpid())+
        ",\"pointer_bytes\":"+std::to_string(sizeof(void *))+",\"cpu_root_errno\":"+std::to_string(root_error)+
        ",\"selinux\":"+read_opened(open("/proc/self/attr/current",O_RDONLY|O_CLOEXEC))+",\"files\":{";
    bool first=true;
    for (unsigned cpu=0;cpu<8;++cpu) {
        for (const char *reg:{"midr_el1","revidr_el1"}) {
            std::string name="cpu"+std::to_string(cpu)+"/regs/identification/"+reg;
            std::string absolute=root+"/"+name;
            if (!first) result+=",";
            first=false;
            result+=quote(name)+":{\"libc\":"+read_opened(open(absolute.c_str(),O_RDONLY|O_CLOEXEC));
            result+=",\"syscall\":"+read_opened(int(syscall(SYS_openat,AT_FDCWD,absolute.c_str(),O_RDONLY|O_CLOEXEC,0)));
            if (relative<0) errno=root_error;
            result+=",\"relative_openat\":"+read_opened(relative<0?-1:openat(relative,name.c_str(),O_RDONLY|O_CLOEXEC))+"}";
        }
    }
    if (relative>=0) close(relative);
    result+="},\"directories\":{";
    for (unsigned cpu=0;cpu<8;++cpu) {
        if (cpu) result+=",";
        std::string name="cpu"+std::to_string(cpu)+"/regs/identification";
        result+=quote(name)+":"+directory(root+"/"+name);
    }
    result+="}}";
    return env->NewStringUTF(result.c_str());
}
