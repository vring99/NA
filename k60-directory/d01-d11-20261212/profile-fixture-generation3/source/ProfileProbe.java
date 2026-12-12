package io.nativeprofile.cpuprofilefixture;

import android.content.Context;
import android.os.Build;
import android.os.Process;
import android.system.ErrnoException;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.TreeSet;
import org.json.JSONObject;
import org.json.JSONArray;

/** Observe genuine Java and native interfaces under the actual ordinary or isolated Android process. */
public final class ProfileProbe {
    static { System.loadLibrary("cpuprofileprobe"); }

    /** Query the supplied public paths through libc, direct syscalls and relative opens, without replacement code. */
    private static native String nativeMeasurements(String[] paths, String[] directories);

    /** Keep exact file bytes or the original exception and errno without substituting fixture expectations. */
    private static JSONObject javaRead(String path) throws Exception {
        JSONObject result = new JSONObject();
        try (InputStream input = new FileInputStream(path); ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int count;
            while ((count = input.read(buffer)) != -1) {
                if (output.size() + count > 65536) throw new java.io.IOException("observation limit");
                output.write(buffer, 0, count);
            }
            result.put("state", "ok");
            result.put("value", new String(output.toByteArray(), StandardCharsets.UTF_8));
        } catch (Exception error) {
            result.put("state", "error");
            result.put("exception", error.getClass().getName());
            result.put("detail", String.valueOf(error.getMessage()));
            Throwable cause = error;
            for (int depth = 0; cause != null && depth < 8; depth++, cause = cause.getCause()) {
                if (cause instanceof ErrnoException) { result.put("errno", ((ErrnoException) cause).errno); break; }
            }
        }
        return result;
    }

    /** Report the public reflection outcome for an optional vendor field, including genuine absence or access failure. */
    private static JSONObject field(Class<?> owner, String name) throws Exception {
        JSONObject value = new JSONObject();
        try {
            Field member = owner.getDeclaredField(name);
            member.setAccessible(true);
            value.put("state", "ok");
            value.put("type", member.getType().getName());
            value.put("value", JSONObject.wrap(member.get(null)));
        } catch (Throwable error) {
            value.put("state", "error");
            value.put("exception", error.getClass().getName());
            value.put("detail", String.valueOf(error.getMessage()));
        }
        return value;
    }

    /** Compare a recorded result with one immutable byte, denial or missing-node expectation only after measurement. */
    private static boolean matches(JSONObject observation, Object expected) throws Exception {
        if (expected instanceof String) return "ok".equals(observation.optString("state")) && expected.equals(observation.optString("value"));
        if (!"error".equals(observation.optString("state"))) return false;
        int code = observation.optInt("errno", 0);
        String detail = observation.optString("detail");
        if (expected == JSONObject.NULL) return code == 2 || detail.contains("ENOENT");
        if (Boolean.FALSE.equals(expected)) return code == 13 || code == 1 || detail.contains("EACCES") || detail.contains("EPERM");
        throw new IllegalArgumentException("Unsupported fixture expectation");
    }

    /** Collect all expected paths independently, retaining UIDs, capabilities, Java fields and every failed observation. */
    public static JSONObject collect(Context context) throws Exception {
        JSONObject expected;
        try (InputStream input = context.getAssets().open("captured-paths.json"); ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int count;
            while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count);
            expected = new JSONObject(new String(output.toByteArray(), StandardCharsets.UTF_8));
        }
        ArrayList<String> paths = new ArrayList<>();
        TreeSet<String> directories = new TreeSet<>();
        java.util.Iterator<String> keys = expected.keys();
        while (keys.hasNext()) {
            String path = keys.next();
            paths.add(path);
            directories.add(path.substring(0, path.lastIndexOf('/')));
        }
        directories.add("/sys/devices/system/cpu");
        directories.add("/sys/devices/system/cpu/cpufreq");
        JSONObject result = new JSONObject(nativeMeasurements(paths.toArray(new String[0]), directories.toArray(new String[0])));
        result.put("java_uid", Process.myUid());
        result.put("java_pid", Process.myPid());
        result.put("java_64bit", Process.is64Bit());
        result.put("declared_package", context.getPackageName());
        result.put("root_requested", false);
        JSONObject files = result.getJSONObject("files");
        int comparable = 0, matched = 0;
        for (String path : paths) {
            JSONObject file = files.getJSONObject(path);
            file.put("java", javaRead(path));
            for (String route : new String[]{"java", "libc", "syscall", "relative_openat"}) {
                JSONObject observation = file.getJSONObject(route);
                boolean equal = matches(observation, expected.get(path));
                observation.put("matches_captured", equal);
                comparable++;
                if (equal) matched++;
            }
        }
        JSONObject build = new JSONObject();
        for (String name : new String[]{"SKU", "ODM_SKU", "IS_MIUI", "HWFINGERPRINT", "FINGERPRINTEX"}) build.put(name, field(Build.class, name));
        result.put("build", build);
        JSONObject version = new JSONObject();
        for (String name : new String[]{"SDK_INT", "DEVICE_INITIAL_SDK_INT", "MIN_SUPPORTED_TARGET_SDK_INT"}) version.put(name, field(Build.VERSION.class, name));
        result.put("version", version);
        JSONArray names = new JSONArray();
        for (Field member : Build.class.getDeclaredFields()) names.put(member.getName());
        result.put("declared_build_fields", names);
        result.put("comparisons", comparable);
        result.put("matches_captured", matched);
        String[] sourcePaths = {
            "/sys/devices/system/cpu/uevent",
            "/sys/devices/system/cpu/cpu0/uevent",
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_setspeed",
            "/sys/devices/system/cpu/cpu0/topology/package_cpus_list",
            "/sys/devices/soc0/uevent",
            "/sys/class/kgsl/kgsl-3d0/dev",
            "/sys/class/kgsl/kgsl-3d0/uevent",
            "/sys/devices/platform/soc/3d00000.qcom,kgsl-3d0/kgsl/kgsl-3d0/dev",
            "/sys/class/kgsl/kgsl-3d0/nonexistent_probe"
        };
        JSONObject original = new JSONObject(nativeMeasurements(sourcePaths, new String[0]));
        JSONObject originalFiles = original.getJSONObject("files");
        for (String path : sourcePaths) originalFiles.getJSONObject(path).put("java", javaRead(path));
        result.put("source_files", originalFiles);
        result.put("source_probe_uid", original.getInt("native_uid"));
        result.put("source_probe_pid", original.getInt("native_pid"));
        result.put("scope", "Actual ordinary/isolated Android UIDs; expectations never replace an observed value");
        return result;
    }
}
