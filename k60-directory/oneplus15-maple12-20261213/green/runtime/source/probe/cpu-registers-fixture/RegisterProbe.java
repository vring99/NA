package io.nativeprofile.cpuregfixture;

import android.content.Context;
import android.os.Process;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.json.JSONObject;

/** Measure original Java/native system paths without Root, replacement code or copied identities. */
public final class RegisterProbe {
    static { System.loadLibrary("cpuregprobe"); }

    /** Return native libc, direct-syscall, relative-openat and directory observations for the actual caller. */
    private static native String nativeMeasurements();

    /** Read a bounded file using this actual Java process's permissions, retaining exact newline bytes. */
    private static JSONObject javaRead(String path) throws Exception {
        JSONObject result = new JSONObject();
        try (InputStream input = new FileInputStream(path);
             ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[256];
            int count;
            while ((count = input.read(buffer)) != -1) {
                if (output.size() + count > 1024) throw new java.io.IOException("measurement limit");
                output.write(buffer, 0, count);
            }
            result.put("state", "ok");
            result.put("value", new String(output.toByteArray(), StandardCharsets.UTF_8));
        } catch (Exception error) {
            result.put("state", "error");
            result.put("exception", error.getClass().getName());
            result.put("detail", String.valueOf(error.getMessage()));
        }
        return result;
    }

    /** Collect observed paths and compare them with immutable captured bytes solely as test expectations. */
    public static JSONObject collect(Context context) throws Exception {
        JSONObject result = new JSONObject(nativeMeasurements());
        result.put("java_uid", Process.myUid());
        result.put("java_pid", Process.myPid());
        result.put("java_64bit", Process.is64Bit());
        result.put("declared_package", context.getPackageName());
        result.put("root_requested", false);
        JSONObject expected;
        try (InputStream input = context.getAssets().open("captured-registers.json")) {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int count;
            while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count);
            expected = new JSONObject(new String(output.toByteArray(), StandardCharsets.UTF_8));
        }
        JSONObject files = result.getJSONObject("files");
        int comparable = 0;
        int matched = 0;
        int failedReads = 0;
        java.util.Iterator<String> paths = expected.keys();
        while (paths.hasNext()) {
            String relative = paths.next();
            JSONObject file = files.getJSONObject(relative);
            file.put("java", javaRead("/sys/devices/system/cpu/" + relative));
            for (String route : new String[]{"java", "libc", "syscall", "relative_openat"}) {
                JSONObject observation = file.getJSONObject(route);
                boolean read = "ok".equals(observation.optString("state"));
                boolean equal = read && expected.getString(relative).equals(observation.optString("value"));
                observation.put("matches_captured", equal);
                comparable++;
                if (equal) matched++;
                if (!read) failedReads++;
            }
        }
        result.put("comparisons", comparable);
        result.put("matches_captured", matched);
        result.put("failed_reads", failedReads);
        result.put("scope", "Actual app UID measurements; a baseline mismatch is retained as an observation");
        return result;
    }
}
