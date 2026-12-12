package io.nativeprofile.hwframeworkfixture;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Process;
import android.provider.Settings;
import java.lang.reflect.InvocationTargetException;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONObject;

/** Observe framework, package and service APIs without requesting Root or including any replacement classes. */
public final class FrameworkProbe {
    static { System.loadLibrary("cpuregprobe"); }

    /** Read actual framework metadata and SDK caches through this process's JNI class resolution. */
    private static native String nativeMeasurements();

    private interface Query {
        /** Run one independently reported Java observation. */
        Object read() throws Throwable;
    }

    /** Preserve underlying permission failures separately from unavailable classes or methods. */
    private static JSONObject observe(Query query) throws Exception {
        JSONObject result = new JSONObject();
        try {
            Object value = query.read();
            result.put("state", value == null ? "null" : "ok");
            result.put("value", value == null ? JSONObject.NULL : value);
        } catch (Throwable error) {
            while (error instanceof InvocationTargetException && error.getCause() != null) error = error.getCause();
            result.put("state", error instanceof SecurityException ? "denied" : "unsupported");
            result.put("exception", error.getClass().getName());
            result.put("detail", String.valueOf(error.getMessage()));
        }
        return result;
    }

    /** Query a real PackageManager record; invisibility is not interpreted as proof of absence. */
    private static JSONObject packageInfo(Context context, String name) throws Exception {
        return observe(() -> {
            PackageInfo info = context.getPackageManager().getPackageInfo(name, 0);
            JSONObject record = new JSONObject();
            record.put("package_name", info.packageName);
            record.put("version_name", info.versionName);
            record.put("version_code", info.getLongVersionCode());
            record.put("enabled", info.applicationInfo != null && info.applicationInfo.enabled);
            return record;
        });
    }

    /** Enumerate only the original collector's three service actions, retaining actual package/component records. */
    private static JSONObject services(Context context, String action) throws Exception {
        return observe(() -> {
            List<ResolveInfo> resolved = context.getPackageManager().queryIntentServices(new Intent(action), 0);
            JSONArray values = new JSONArray();
            for (ResolveInfo item : resolved) {
                JSONObject service = new JSONObject();
                service.put("package", item.serviceInfo.packageName);
                service.put("class", item.serviceInfo.name);
                service.put("exported", item.serviceInfo.exported);
                service.put("enabled", item.serviceInfo.enabled);
                service.put("permission", item.serviceInfo.permission == null ? JSONObject.NULL : item.serviceInfo.permission);
                values.put(service);
            }
            return values;
        });
    }

    /** Measure reflection, direct DEX accesses and JNI from the actual ordinary or isolated application identity. */
    public static JSONObject collect(Context context) throws Exception {
        JSONObject result = new JSONObject(nativeMeasurements());
        result.put("java_uid", Process.myUid());
        result.put("java_pid", Process.myPid());
        result.put("java_64bit", Process.is64Bit());
        result.put("declared_package", context.getPackageName());
        result.put("root_requested", false);
        ClassLoader loader = context.getClassLoader();
        JSONObject reflection = new JSONObject();
        reflection.put("getOsBrand", observe(() -> Class.forName("com.huawei.system.BuildEx", false, loader)
            .getMethod("getOsBrand").invoke(null)));
        reflection.put("EMUI_SDK_INT", observe(() -> Class.forName("com.huawei.android.os.BuildEx$VERSION", false, loader)
            .getField("EMUI_SDK_INT").getInt(null)));
        reflection.put("EMUI_SUB_SDK_INT", observe(() -> Class.forName("com.huawei.android.os.BuildEx$VERSION", false, loader)
            .getField("EMUI_SUB_SDK_INT").getInt(null)));
        reflection.put("getUDID", observe(() -> Class.forName("com.huawei.android.os.BuildEx", false, loader)
            .getMethod("getUDID").invoke(null)));
        reflection.put("boot_loader_matches", observe(() ->
            Class.forName("com.huawei.system.BuildEx", false, loader).getClassLoader() == Object.class.getClassLoader()));
        result.put("reflection", reflection);
        JSONObject modifiers = new JSONObject();
        for (String field : new String[]{"EMUI_SDK_INT", "EMUI_SUB_SDK_INT"}) {
            modifiers.put(field, observe(() -> Class.forName(
                "com.huawei.android.os.BuildEx$VERSION", false, loader).getField(field).getModifiers()));
        }
        result.put("sdk_field_modifiers", modifiers);
        JSONObject direct = new JSONObject();
        direct.put("getOsBrand", observe(DirectProbe::osBrand));
        direct.put("EMUI_SDK_INT", observe(DirectProbe::sdk));
        direct.put("EMUI_SUB_SDK_INT", observe(DirectProbe::subSdk));
        direct.put("getUDID", observe(DirectProbe::udid));
        result.put("direct_dex", direct);
        JSONObject versionCaches = new JSONObject();
        for (String field : new String[]{"DEVICE_INITIAL_SDK_INT", "MIN_SUPPORTED_TARGET_SDK_INT"}) {
            versionCaches.put(field, observe(() -> Class.forName("android.os.Build$VERSION", false, loader)
                .getField(field).getInt(null)));
        }
        result.put("version_caches_reflection", versionCaches);
        JSONObject packages = new JSONObject();
        for (String name : new String[]{"com.huawei.hwid", "com.huawei.appmarket", "com.huawei.android.pushagent",
                "com.huawei.hms", "com.huawei.hwid.tv", "com.huawei.hms.core", "com.huawei.hms.core.service", "com.huawei.works"})
            packages.put(name, packageInfo(context, name));
        result.put("packages", packages);
        JSONObject discovery = new JSONObject();
        for (String action : new String[]{"com.uodis.opendevice.OPENIDS_SERVICE", "com.huawei.hms.core.aidlservice", "com.huawei.hms.core"})
            discovery.put(action, services(context, action));
        result.put("service_discovery", discovery);
        JSONObject settings = new JSONObject();
        for (String key : new String[]{"pps_oaid", "pps_track_limit"})
            settings.put(key, observe(() -> Settings.Global.getString(context.getContentResolver(), key)));
        result.put("global_settings", settings);
        result.put("scope", "Independent read-only observations; no vendor classes or replacement implementation packaged");
        return result;
    }
}
