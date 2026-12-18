"""Run the production retirement ownership policy with public historical signer fixtures."""
import base64
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
JDK = Path('C:/Program Files/Java/jdk-17/bin')


def run_family(metadata):
    """Exercise one historical package format through the real ownership verifier."""
    with tempfile.TemporaryDirectory(prefix='na-retire-policy-') as temporary:
        folder = Path(temporary)
        certificate = base64.b64decode((ROOT / ('apps/tests/retired-redaction-signer.cer.b64' if metadata else 'apps/tests/retired-runtime-signer.cer.b64')).read_text())
        trusted = 'f168bb41be64405e7c6e94d4349cb6743a18b34543df99d00f942f551a4be05e' if metadata else '589159142aee94a4edfddc1c925e618ca5dfac988fd1e03dff70222b19811d9c'
        assert hashlib.sha256(certificate).hexdigest() == trusted
        (folder / 'public.cer').write_bytes(certificate)
        arm64, armv7 = b'fixture arm64 native image', b'fixture armv7 native image'
        identity = hashlib.sha256((b'nativeprofile-gpu-redaction-v1\0' if metadata else b'nativeprofile-gpu-container-v1\0') + arm64 + armv7 +
                                  hashlib.sha256(certificate).digest()).hexdigest()[:20]
        name = ('io.nativeprofile.gpuredaction.runtime.h' if metadata else 'io.nativeprofile.gpu.runtime.h') + identity
        library = 'libnativeprofile_gpu_redaction.so' if metadata else 'libnativeprofile_gpu.so'
        application = folder / 'data/app' / name
        application.mkdir(parents=True)
        apk = application / 'base.apk'
        with zipfile.ZipFile(apk, 'w') as archive:
            archive.writestr('lib/arm64-v8a/' + library, arm64)
            archive.writestr('lib/armeabi-v7a/' + library, armv7)
        stubs = {
            'android/os/Build.java': 'package android.os; public class Build { public static class VERSION { public static int SDK_INT=37; } }',
            'android/content/pm/Signature.java': 'package android.content.pm; public class Signature { byte[] b; public Signature(byte[] b){this.b=b;} public byte[] toByteArray(){return b;} }',
            'android/content/pm/SigningInfo.java': 'package android.content.pm; public class SigningInfo { public Signature[] values; public Signature[] getApkContentsSigners(){return values;} }',
            'android/content/pm/ApplicationInfo.java': 'package android.content.pm; public class ApplicationInfo { public static final int FLAG_SYSTEM=1, FLAG_HAS_CODE=4, FLAG_UPDATED_SYSTEM_APP=128; public int flags; public String packageName,sourceDir; }',
            'android/content/pm/PackageInfo.java': 'package android.content.pm; public class PackageInfo { public String packageName; public ApplicationInfo applicationInfo; public Signature[] signatures; public SigningInfo signingInfo; }',
            'android/content/pm/PackageManager.java': '''package android.content.pm;
public class PackageManager {
 public static final int GET_SIGNATURES=64,GET_SIGNING_CERTIFICATES=134217728;
 public PackageInfo candidate;
 public static class NameNotFoundException extends Exception {}
 public java.util.List<ApplicationInfo> getInstalledApplications(int f){return java.util.Arrays.asList(candidate.applicationInfo);}
 public PackageInfo getPackageInfo(String n,int f)throws NameNotFoundException {
  if(!candidate.packageName.equals(n))throw new NameNotFoundException();return candidate;
 }
}''',
            'io/nativeprofile/apps/AppCatalog.java': '''package io.nativeprofile.apps;
class AppCatalog {
 static class Context { android.content.pm.PackageManager getPackageManager(){return new android.content.pm.PackageManager();} }
 static Context systemContext(){return new Context();}
}''',
        }
        for name_in_fixture, text in stubs.items():
            target = folder / name_in_fixture
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding='utf-8')
        source = (ROOT / 'apps/src/io/nativeprofile/apps/RetiredRuntimePackages.java').read_text(encoding='utf-8')
        source = source.replace('path.startsWith("/data/app/")',
                                'path.startsWith(new File(System.getProperty("fixture"),"data/app").getCanonicalPath()+File.separator)')
        source = source.replace('path.endsWith("/base.apk")', 'path.endsWith(File.separator+"base.apk")')
        (folder / 'io/nativeprofile/apps/RetiredRuntimePackages.java').write_text(source, encoding='utf-8')
        harness = r'''package io.nativeprofile.apps;
import android.content.pm.*;
import android.os.Build;
import java.nio.file.*;
import java.security.MessageDigest;
public class RetirementPolicyTest {
 static int checks;
 /** Fail on a violated ownership invariant instead of treating an empty scan as success. */
 static void check(boolean value,String label){if(!value)throw new AssertionError(label);checks++;}
 /** Exercise actual production signer, native-content and scan policy with PM metadata fixtures. */
 public static void main(String[] args)throws Exception {
  byte[] certificate=Files.readAllBytes(Paths.get(args[2]));
  String trusted=args[3];
  PackageInfo info=new PackageInfo();info.packageName=args[1];
  info.applicationInfo=new ApplicationInfo();info.applicationInfo.packageName=args[1];
  info.applicationInfo.sourceDir=new java.io.File(args[0]).getCanonicalPath();
  info.signatures=new Signature[]{new Signature(certificate)};
  info.signingInfo=new SigningInfo();info.signingInfo.values=info.signatures;
  check(RetiredRuntimePackages.container(info,trusted),"historical signer and content accepted");
  check(!RetiredRuntimePackages.container(info,"wrong signer"),"different signer rejected");
  check(!RetiredRuntimePackages.container(info,null),"missing trust rejected");
  check(!RetiredRuntimePackages.container(null,trusted),"missing metadata rejected");
  info.packageName=args[1].substring(0,args[1].length()-20)+"00000000000000000000";
  check(!RetiredRuntimePackages.container(info,trusted),"forged content identity rejected");
  info.packageName=args[1]+".other";
  check(!RetiredRuntimePackages.container(info,trusted),"prefix match insufficient");
  info.packageName=args[1];info.applicationInfo.flags=ApplicationInfo.FLAG_HAS_CODE;
  check(!RetiredRuntimePackages.container(info,trusted),"code-bearing application preserved");
  info.applicationInfo.flags=ApplicationInfo.FLAG_SYSTEM;
  check(!RetiredRuntimePackages.container(info,trusted),"system application preserved");
  info.applicationInfo.flags=0;
  PackageManager manager=new PackageManager();manager.candidate=info;
  for(int api:new int[]{27,37}) {
   Build.VERSION.SDK_INT=api;
   java.util.List<String> records=RetiredRuntimePackages.scan(manager);
   check(records.size()==1 && records.get(0).startsWith(args[1]+" "),"current owned package eligible on API "+api);
   info.signatures=new Signature[]{new Signature(new byte[]{1,2,3})};info.signingInfo.values=info.signatures;
   check(RetiredRuntimePackages.scan(manager).isEmpty(),"untrusted package preserved on API "+api);
   info.signatures=new Signature[]{new Signature(certificate)};info.signingInfo.values=info.signatures;
  }
  System.out.println("PASS retirement signer/content policy checks="+checks);
 }
}'''
        (folder / 'io/nativeprofile/apps/RetirementPolicyTest.java').write_text(harness, encoding='utf-8')
        subprocess.run([str(JDK / 'javac.exe'), '-encoding', 'UTF-8', '-d', str(folder / 'classes'),
                        *map(str, folder.rglob('*.java'))], check=True, capture_output=True)
        result = subprocess.run([str(JDK / 'java.exe'), '-Dfixture=' + str(folder), '-cp', str(folder / 'classes'),
                                 'io.nativeprofile.apps.RetirementPolicyTest', str(apk), name, str(folder / 'public.cer'), trusted],
                                capture_output=True, text=True)
        if result.returncode:
            raise AssertionError(result.stdout + result.stderr)
        print(result.stdout, end='')


# Verify both retired package families using public signer fixtures.
def main():
    """Retain complete signer, native-content, Android API and foreign-package coverage."""
    run_family(False)
    run_family(True)


if __name__ == '__main__':
    main()
