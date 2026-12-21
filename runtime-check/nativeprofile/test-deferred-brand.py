"""Check production startup selection and the exact Java-to-DEX source binding."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import zlib

ROOT = Path(__file__).resolve().parent


def java_fields(jdk, android, output):
    """Compile the actual Java helper with small host-only Android boundaries and exercise optional field variants."""
    stubs = {
        'android/os/Process.java': '''package android.os;
public class Process {
    /** Supply only the diagnostic process ID used by the real writer. */
    public static int myPid() { return 123; }
}''',
        'android/os/SystemClock.java': '''package android.os;
public class SystemClock {
    /** Keep the host fixture independent of Android clock services. */
    public static long elapsedRealtime() { return 1; }
    /** Keep unused UI timing boundaries deterministic. */
    public static long elapsedRealtimeNanos() { return 1000000; }
}''',
        'android/util/Log.java': '''package android.util;
public class Log {
    /** Suppress ordinary host diagnostic output. */
    public static int i(String tag, String text) { return 0; }
    /** Preserve the underlying writer failure when the host test fails. */
    public static int e(String tag, String text, Throwable error) { error.printStackTrace(); return 0; }
    /** Suppress unrelated host UI warnings. */
    public static int w(String tag, String text, Throwable error) { return 0; }
}''',
        'android/view/accessibility/AccessibilityNodeInfo.java': '''package android.view.accessibility;
import android.view.View;
public class AccessibilityNodeInfo {
    /** Expose the actual method signature without installing an Android query service. */
    public void setQueryFromAppProcessEnabled(View view, boolean enabled) {}
    /** Keep unused host UI traversal empty. */
    public AccessibilityNodeInfo getChild(int index, int strategy) { return null; }
    /** Keep unused host UI traversal invisible. */
    public boolean isVisibleToUser() { return false; }
    /** Keep unused host UI traversal text-free. */
    public CharSequence getText() { return null; }
    /** Keep unused host UI traversal child-free. */
    public int getChildCount() { return 0; }
    /** No Android node resources are allocated in the host fixture. */
    public void recycle() {}
}'''
    }
    shared = output / 'java-stubs'
    sources = []
    for name, contents in stubs.items():
        path = shared / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding='utf-8')
        sources.append(str(path))
    suffix = '.exe' if os.name == 'nt' else ''
    for name, optional in {
        'present': 'public static String BRAND_FOR_ATTESTATION="original-attestation-brand", MANUFACTURER_FOR_ATTESTATION="original-attestation-maker";',
        'absent': '',
        'brand-only': 'public static String BRAND_FOR_ATTESTATION="original-attestation-brand";',
        'manufacturer-only': 'public static String MANUFACTURER_FOR_ATTESTATION="original-attestation-maker";',
        'null-originals': 'public static String BRAND_FOR_ATTESTATION=null, MANUFACTURER_FOR_ATTESTATION=null;'
    }.items():
        directory = output / 'java' / name
        build = directory / 'src/android/os/Build.java'
        build.parent.mkdir(parents=True, exist_ok=True)
        build.write_text('package android.os; public class Build { public static String BRAND="original-brand", '
                         'MANUFACTURER="original-maker";' + optional + '}', encoding='utf-8')
        classes = directory / 'classes'
        classes.mkdir(parents=True, exist_ok=True)
        subprocess.run([str(jdk / ('bin/javac' + suffix)), '-encoding', 'UTF-8', '-classpath', str(android),
                        '-d', str(classes), *sources, str(build),
                        str(ROOT / 'brand-startup/src/io/nativeprofile/startup/DeferredBrand.java'),
                        str(ROOT / 'brand-startup/tests/DeferredBrandFieldsTest.java')], check=True)
        subprocess.run([str(jdk / ('bin/java' + suffix)), '-classpath', str(classes) + os.pathsep + str(android),
                        'DeferredBrandFieldsTest'], check=True)
        print('PASS deferred Java fields: ' + name)


def main():
    """Run the real native policies and reject stale generated Java bytecode; this is not an ART/UI acceptance test."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=Path("D:/mingw64/bin/g++.exe"))
    parser.add_argument("--output", type=Path, default=ROOT / "build/deferred-brand-tests")
    parser.add_argument("--jdk", type=Path, default=Path("D:/Android/Android Studio/jbr"))
    parser.add_argument("--android", type=Path, default=ROOT / "build/toolchains/android-platform-35/android.jar")
    args = parser.parse_args()
    header = (ROOT / "runtime/deferred-brand-dex.hpp").read_text(encoding="utf-8")
    record = json.loads(header.splitlines()[2][3:])
    source = ROOT / "brand-startup/src/io/nativeprofile/startup/DeferredBrand.java"
    assert hashlib.sha256(source.read_bytes()).hexdigest() == record["java_sha256"], "Stale embedded Java source"
    data = bytes(int(value, 16) for value in re.findall(r"0x([0-9a-f]{2})", header))
    assert len(data) == record["dex_bytes"] and data.startswith(b"dex\n")
    assert hashlib.sha256(data).hexdigest() == record["dex_sha256"]
    assert int.from_bytes(data[8:12], "little") == zlib.adler32(data[12:])
    assert data[12:32] == hashlib.sha1(data[32:]).digest()
    output = args.output
    output.mkdir(parents=True, exist_ok=True)
    executable = output / "selection.exe"
    subprocess.run([str(args.compiler), "-std=c++17", "-O0", "-static", "-I", str(ROOT),
                    str(ROOT / "probe/deferred-brand-selection.cpp"), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
    java_fields(args.jdk, args.android, output)
    print("PASS embedded DEX matches the exact public Java source")


if __name__ == "__main__":
    main()
