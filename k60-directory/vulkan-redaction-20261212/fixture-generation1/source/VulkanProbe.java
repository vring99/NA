package io.nativeprofile.vulkanfixture;

import android.content.Context;
import android.os.Build;
import android.os.Process;
import org.json.JSONObject;

/** Read real graphics APIs in an ordinary or platform-created isolated process; no replacement code or Root request. */
public final class VulkanProbe {
    static { System.loadLibrary("vulkanprobe"); }

    /** Resolve and call actual Vulkan/GLES functions, including a separately loaded native consumer. */
    private static native String nativeMeasurements(String nativeLibraryDirectory);

    /** Bind native observations to actual Android process identity and the application's own installed library path. */
    public static JSONObject collect(Context context) throws Exception {
        JSONObject result = new JSONObject(nativeMeasurements(context.getApplicationInfo().nativeLibraryDir));
        result.put("java_uid", Process.myUid());
        result.put("java_pid", Process.myPid());
        result.put("java_64bit", Process.is64Bit());
        result.put("root_requested", false);
        result.put("model", Build.MODEL);
        result.put("sdk_int", Build.VERSION.SDK_INT);
        try {
            Object brand = Class.forName("com.huawei.system.BuildEx", false, context.getClassLoader())
                .getMethod("getOsBrand").invoke(null);
            result.put("huawei_os_brand", brand);
        } catch (Throwable error) {
            result.put("huawei_os_brand_error", error.getClass().getName());
        }
        return result;
    }
}
