package io.nativeprofile.apps;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Authenticate both retired native-only container formats for removal; this helper never installs or loads them. */
public final class RetiredRuntimePackages {
    private static final String PREFIX = "io.nativeprofile.gpu.runtime.h";
    private static final String METADATA_PREFIX = "io.nativeprofile.gpuredaction.runtime.h";
    private static final String METADATA_CERTIFICATE_SHA256 =
            "f168bb41be64405e7c6e94d4349cb6743a18b34543df99d00f942f551a4be05e";
    private static final String CERTIFICATE_SHA256 =
            "589159142aee94a4edfddc1c925e618ca5dfac988fd1e03dff70222b19811d9c";

    /** Accept only the exact content-addressed package grammar emitted by the runtime builder. */
    static boolean managedName(String name) {
        return name != null && name.matches("io\\.nativeprofile\\.(?:gpu|gpuredaction)\\.runtime\\.h[0-9a-f]{20}");
    }

    /** Read the actual current signer, retaining API 26 compatibility without trusting certificate history. */
    @SuppressWarnings("deprecation")
    private static Signature signer(PackageInfo info) {
        if (info == null) return null;
        Signature[] signatures = Build.VERSION.SDK_INT >= 28
                ? info.signingInfo == null ? null : info.signingInfo.getApkContentsSigners()
                : info.signatures;
        return signatures != null && signatures.length == 1 ? signatures[0] : null;
    }

    /** Recompute the content identity emitted by the retired container builder. */
    private static void library(MessageDigest digest, ZipFile archive, String name) throws Exception {
        ZipEntry entry = archive.getEntry(name);
        if (entry == null || entry.isDirectory()) throw new IllegalArgumentException("runtime library");
        try (InputStream input = archive.getInputStream(entry)) {
            byte[] buffer = new byte[32768];
            int total = 0;
            int count;
            while ((count = input.read(buffer)) != -1) {
                total += count;
                if (total > 8 * 1024 * 1024) throw new IllegalArgumentException("runtime size");
                digest.update(buffer, 0, count);
            }
            if (total == 0) throw new IllegalArgumentException("empty runtime");
        }
    }

    /** Return lowercase hexadecimal without depending on Android-specific utility methods. */
    private static String hex(byte[] bytes) {
        char[] result = new char[bytes.length * 2];
        char[] digits = "0123456789abcdef".toCharArray();
        for (int i = 0; i < bytes.length; i++) {
            result[i * 2] = digits[(bytes[i] & 255) >>> 4];
            result[i * 2 + 1] = digits[bytes[i] & 15];
        }
        return new String(result);
    }

    /** Confirm native contents, current signer and package suffix all match the genuine builder format. */
    static boolean container(PackageInfo info, String trustedCertificate) throws Exception {
        if (info == null) return false;
        Signature actual = signer(info);
        if (!managedName(info.packageName) || actual == null || trustedCertificate == null
                || !trustedCertificate.equals(hex(MessageDigest.getInstance("SHA-256").digest(actual.toByteArray())))
                || info.applicationInfo == null
                || (info.applicationInfo.flags & (ApplicationInfo.FLAG_HAS_CODE | ApplicationInfo.FLAG_SYSTEM
                | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0) return false;
        boolean metadata = info.packageName.startsWith(METADATA_PREFIX);
        MessageDigest identity = MessageDigest.getInstance("SHA-256");
        try (ZipFile archive = new ZipFile(info.applicationInfo.sourceDir)) {
            java.util.Enumeration<? extends ZipEntry> entries = archive.entries();
            while (entries.hasMoreElements()) {
                if (entries.nextElement().getName().endsWith(".dex")) return false;
            }
            if (metadata) {
                identity.update("nativeprofile-gpu-redaction-v1\0".getBytes("UTF-8"));
                library(identity, archive, "lib/arm64-v8a/libnativeprofile_gpu_redaction.so");
                library(identity, archive, "lib/armeabi-v7a/libnativeprofile_gpu_redaction.so");
            } else {
                boolean aliases = archive.getEntry("lib/arm64-v8a/libnativeprofile_gpu_resource_0.so") != null;
                if (aliases != (archive.getEntry("lib/armeabi-v7a/libnativeprofile_gpu_resource_0.so") != null)) return false;
                identity.update((aliases ? "nativeprofile-gpu-container-v2\0"
                        : "nativeprofile-gpu-container-v1\0").getBytes("UTF-8"));
                library(identity, archive, "lib/arm64-v8a/libnativeprofile_gpu.so");
                library(identity, archive, "lib/armeabi-v7a/libnativeprofile_gpu.so");
                if (aliases) {
                    library(identity, archive, "lib/arm64-v8a/libnativeprofile_gpu_resource_0.so");
                    library(identity, archive, "lib/armeabi-v7a/libnativeprofile_gpu_resource_0.so");
                }
            }
        }
        identity.update(MessageDigest.getInstance("SHA-256").digest(actual.toByteArray()));
        return info.packageName.equals((metadata ? METADATA_PREFIX : PREFIX) + hex(identity.digest()).substring(0, 20));
    }

    /** Bind a registry recovery result to the exact APK bytes checked again by the shell before uninstall. */
    private static String fileHash(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = new FileInputStream(file)) {
            byte[] buffer = new byte[32768];
            int count;
            while ((count = input.read(buffer)) != -1) digest.update(buffer, 0, count);
        }
        return hex(digest.digest());
    }

    /** Enumerate user 0 candidates only; a package disappearing during the scan does not block its peers. */
    @SuppressWarnings("deprecation")
    static List<String> scan(PackageManager manager) throws Exception {
        int flags = Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES;
        List<String> records = new ArrayList<>();
        for (ApplicationInfo application : manager.getInstalledApplications(0)) {
            if (!managedName(application.packageName)) continue;
            try {
                PackageInfo candidate = manager.getPackageInfo(application.packageName, flags);
                if (candidate.applicationInfo == null || candidate.applicationInfo.sourceDir == null) continue;
                File apk = new File(candidate.applicationInfo.sourceDir);
                String path = apk.getPath();
                if (!path.startsWith("/data/app/") || !path.endsWith("/base.apk")
                        || !path.equals(apk.getCanonicalPath()) || !apk.isFile()
                        || !container(candidate, candidate.packageName.startsWith(METADATA_PREFIX)
                                ? METADATA_CERTIFICATE_SHA256 : CERTIFICATE_SHA256)) continue;
                records.add(candidate.packageName + " " + fileHash(apk));
            } catch (PackageManager.NameNotFoundException | java.io.IOException | IllegalArgumentException ignored) {
                // Missing or unreadable packages remain untouched and may be retried next installation.
            }
        }
        return records;
    }

    /** Print authenticated public recovery records without installing, deleting or launching an application. */
    public static void main(String[] args) {
        try {
            if (args.length != 0) throw new IllegalArgumentException("arguments");
            List<String> records = scan(AppCatalog.systemContext().getPackageManager());
            for (String record : records) System.out.println(record);
        } catch (Exception failure) {
            System.err.println("retired_runtime_discovery_failed " + failure.getClass().getSimpleName()
                    + ": " + failure.getMessage());
            System.exit(1);
        }
    }
}
