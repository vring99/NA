package io.nativeprofile.startup;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.ContextWrapper;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;
import android.view.View;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.inspector.WindowInspector;
import java.lang.ref.WeakReference;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Objects;

/** Optional, process-local startup compatibility. All callbacks are Java-owned after the NA image unloads. */
public final class DeferredBrand implements Application.ActivityLifecycleCallbacks, Runnable {
    private static final String TAG = "NATIVEPROFILE_BRAND";
    private static final String PACKAGE = "com.eltavine.duckdetector";
    private static final String ACTIVITY = PACKAGE + ".MainActivity";
    private static DeferredBrand active;
    private final Field brandField;
    private final Field manufacturerField;
    private final Field attestationBrandField;
    private final Field attestationManufacturerField;
    private final String originalBrand;
    private final String originalManufacturer;
    private final String originalAttestationBrand;
    private final String originalAttestationManufacturer;
    private final String targetBrand;
    private final String targetManufacturer;
    private final String targetAttestationBrand;
    private final String targetAttestationManufacturer;
    private final Method queryFromApp;
    private final Method childFromApp;
    private Handler handler;
    private Application application;
    private WeakReference<Activity> current = new WeakReference<>(null);
    private long deadline;
    private final long startedAt = SystemClock.elapsedRealtime();
    private boolean pending = true;
    private boolean observedWindow;

    /** Look up an optional existing field; only field absence is a compatible no-op. */
    private static Field optionalField(String name) throws Exception {
        try {
            Field field = Build.class.getDeclaredField(name);
            field.setAccessible(true);
            return field;
        } catch (NoSuchFieldException absent) {
            return null;
        }
    }

    /** Capture the ordinary pair and any existing optional pair without changing native property visibility. */
    private DeferredBrand(String brand, String manufacturer, String attestationBrand,
                          String attestationManufacturer) throws Exception {
        brandField = Build.class.getDeclaredField("BRAND");
        manufacturerField = Build.class.getDeclaredField("MANUFACTURER");
        brandField.setAccessible(true);
        manufacturerField.setAccessible(true);
        originalBrand = (String) brandField.get(null);
        originalManufacturer = (String) manufacturerField.get(null);
        attestationBrandField = optionalField("BRAND_FOR_ATTESTATION");
        attestationManufacturerField = optionalField("MANUFACTURER_FOR_ATTESTATION");
        originalAttestationBrand = attestationBrandField == null ? null : (String) attestationBrandField.get(null);
        originalAttestationManufacturer = attestationManufacturerField == null ? null : (String) attestationManufacturerField.get(null);
        targetBrand = brand;
        targetManufacturer = manufacturer;
        targetAttestationBrand = attestationBrand;
        targetAttestationManufacturer = attestationManufacturer;
        queryFromApp = AccessibilityNodeInfo.class.getMethod("setQueryFromAppProcessEnabled", View.class, boolean.class);
        childFromApp = AccessibilityNodeInfo.class.getMethod("getChild", int.class, int.class);
        deadline = SystemClock.elapsedRealtime() + 15000;
    }

    /** Start only an explicitly selected main process. Failure leaves the normal immediate writer in control. */
    public static synchronized boolean start(String process, String brand, String manufacturer,
                                             String attestationBrand, String attestationManufacturer) {
        if (active != null || !PACKAGE.equals(process) || brand == null || manufacturer == null ||
            attestationBrand == null || attestationManufacturer == null ||
            (!"huawei".equalsIgnoreCase(brand) && !"huawei".equalsIgnoreCase(manufacturer))) return false;
        try {
            DeferredBrand instance = new DeferredBrand(brand, manufacturer, attestationBrand, attestationManufacturer);
            if (!instance.write(false, "armed_original")) return false;
            Thread bootstrap = new Thread(() -> instance.awaitMainLooper(), "np-brand-startup");
            bootstrap.setDaemon(true);
            bootstrap.start();
            active = instance;
            Log.i(TAG, "armed pid=" + android.os.Process.myPid() +
                " brand=" + instance.originalBrand + " manufacturer=" + instance.originalManufacturer);
            return true;
        } catch (Throwable error) {
            Log.e(TAG, "prepare_failed", error);
            return false;
        }
    }

    /** Wait for ActivityThread to create its main looper, without retaining native callbacks or elevated descriptors. */
    private void awaitMainLooper() {
        try {
            Looper looper;
            while ((looper = Looper.getMainLooper()) == null &&
                SystemClock.elapsedRealtime() < deadline) Thread.sleep(10);
            if (looper == null) {
                write(true, "no_main_looper");
                return;
            }
            handler = new Handler(looper);
            handler.post(this);
        } catch (Throwable error) {
            write(true, "bootstrap_failed");
            Log.e(TAG, "bootstrap_failed", error);
        }
    }

    /** Write and verify the ordinary and existing optional pairs together, preserving separate explicit targets. */
    private boolean write(boolean configured, String reason) {
        try {
            String brand = configured ? targetBrand : originalBrand;
            String manufacturer = configured ? targetManufacturer : originalManufacturer;
            String attestationBrand = configured ? targetAttestationBrand : originalAttestationBrand;
            String attestationManufacturer = configured ? targetAttestationManufacturer : originalAttestationManufacturer;
            brandField.set(null, brand);
            manufacturerField.set(null, manufacturer);
            if (attestationBrandField != null) attestationBrandField.set(null, attestationBrand);
            if (attestationManufacturerField != null) attestationManufacturerField.set(null, attestationManufacturer);
            boolean verified = Objects.equals(brand, brandField.get(null)) &&
                Objects.equals(manufacturer, manufacturerField.get(null)) &&
                (attestationBrandField == null || Objects.equals(attestationBrand, attestationBrandField.get(null))) &&
                (attestationManufacturerField == null || Objects.equals(attestationManufacturer, attestationManufacturerField.get(null)));
            Log.i(TAG, "stage=" + (configured ? "configured" : "original") +
                " reason=" + reason + " verified=" + verified +
                " elapsed_ms=" + (SystemClock.elapsedRealtime() - startedAt) +
                " pid=" + android.os.Process.myPid() + " brand=" + brand +
                " manufacturer=" + manufacturer);
            return verified;
        } catch (Throwable error) {
            Log.e(TAG, "write_failed reason=" + reason, error);
            return false;
        }
    }

    /** Find the actual activity behind a normal window context, bounding wrappers to avoid malformed chains. */
    private static Activity activity(Context context) {
        for (int i = 0; i < 16 && context != null; i++) {
            if (context instanceof Activity) return (Activity) context;
            if (!(context instanceof ContextWrapper)) break;
            Context next = ((ContextWrapper) context).getBaseContext();
            if (next == context) break;
            context = next;
        }
        return null;
    }

    /** Exclude the bootstrap screen that can render before the cached brand decision has run. */
    private static boolean postBootstrapText(CharSequence text, String title, String detail) {
        if (text == null) return false;
        String value = text.toString().trim();
        return !value.isEmpty() && !value.equals(title) && !value.equals(detail);
    }

    /** Read the actual attached node tree through the public in-process query API without guessing virtual IDs. */
    private boolean ready(View view, String title, String detail, long budget) throws Exception {
        if (view == null || view.getVisibility() != View.VISIBLE ||
            !view.isAttachedToWindow() || SystemClock.elapsedRealtimeNanos() >= budget) return false;
        ArrayDeque<AccessibilityNodeInfo> nodes = new ArrayDeque<>();
        AccessibilityNodeInfo root = view.createAccessibilityNodeInfo();
        if (root == null) return false;
        nodes.add(root);
        try {
            queryFromApp.invoke(root, view, true);
            int visited = 0;
            while (!nodes.isEmpty() && visited++ < 128 && SystemClock.elapsedRealtimeNanos() < budget) {
                AccessibilityNodeInfo node = nodes.removeFirst();
                try {
                    if (node.isVisibleToUser() && postBootstrapText(node.getText(), title, detail)) return true;
                    for (int i = 0; i < node.getChildCount() && nodes.size() < 128 &&
                            SystemClock.elapsedRealtimeNanos() < budget; i++) {
                        AccessibilityNodeInfo child =
                            (AccessibilityNodeInfo) childFromApp.invoke(node, i, 0);
                        if (child != null) nodes.addLast(child);
                    }
                } finally {
                    node.recycle();
                }
            }
        } finally {
            while (!nodes.isEmpty()) nodes.removeFirst().recycle();
        }
        return false;
    }

    /** Observe package-owned windows even when DecorContext no longer wraps an Activity; timeout remains a failure path. */
    @Override public void run() {
        if (!pending) return;
        if (SystemClock.elapsedRealtime() >= deadline) {
            pending = false;
            write(true, "timeout");
            return;
        }
        try {
            List<View> windows = WindowInspector.getGlobalWindowViews();
            for (View root : windows) {
                Context context = root.getContext();
                if (context == null || !PACKAGE.equals(context.getPackageName())) continue;
                Activity tracked = current.get();
                if (tracked != null && tracked.getWindow().getDecorView() != root) continue;
                Activity owner = activity(context);
                Context appContext = context.getApplicationContext();
                if (application == null && appContext instanceof Application) {
                    application = (Application) appContext;
                    application.registerActivityLifecycleCallbacks(this);
                }
                if (owner != null) {
                    if (!ACTIVITY.equals(owner.getClass().getName())) continue;
                    current = new WeakReference<>(owner);
                }
                int titleId = context.getResources().getIdentifier("startup_preparing_title", "string", PACKAGE);
                int detailId = context.getResources().getIdentifier("startup_preparing_detail", "string", PACKAGE);
                if (!observedWindow) {
                    observedWindow = true;
                    Log.i(TAG, "window_observed context=" + context.getClass().getName() +
                        " activity=" + (owner == null ? "unwrapped" : owner.getClass().getName()) +
                        " title_id=" + titleId + " detail_id=" + detailId);
                }
                if (titleId == 0 || detailId == 0) continue;
                String title = context.getString(titleId).trim();
                String detail = context.getString(detailId).trim();
                long budget = SystemClock.elapsedRealtimeNanos() + 12000000;
                if (ready(root, title, detail, budget)) {
                    pending = false;
                    write(true, "post_guard_content");
                    return;
                }
            }
        } catch (Throwable error) {
            Log.w(TAG, "window_observation_failed", error);
        }
        handler.postDelayed(this, 50);
    }

    /** Start a new guard window before a recreated main activity reads the paired identity fields again. */
    @Override public void onActivityPreCreated(Activity owner, Bundle state) {
        if (!ACTIVITY.equals(owner.getClass().getName())) return;
        current = new WeakReference<>(owner);
        pending = true;
        deadline = SystemClock.elapsedRealtime() + 15000;
        observedWindow = false;
        write(false, "activity_pre_create");
        handler.removeCallbacks(this);
        handler.post(this);
    }

    /** Restore configured values when the tracked activity ends before publishing content. */
    @Override public void onActivityDestroyed(Activity owner) {
        if (pending && ACTIVITY.equals(owner.getClass().getName()) &&
            (current.get() == null || current.get() == owner)) {
            pending = false;
            handler.removeCallbacks(this);
            write(true, "activity_destroyed");
        }
    }

    /** Creation needs no additional action after the pre-create callback. */
    @Override public void onActivityCreated(Activity owner, Bundle state) {}
    /** Startup remains driven by visible content rather than the activity-start callback. */
    @Override public void onActivityStarted(Activity owner) {}
    /** Resuming does not itself prove that the cached guard has run. */
    @Override public void onActivityResumed(Activity owner) {}
    /** Pausing leaves the process-local configured values intact. */
    @Override public void onActivityPaused(Activity owner) {}
    /** Stopping leaves the process-local configured values intact. */
    @Override public void onActivityStopped(Activity owner) {}
    /** The helper stores no activity state or user data. */
    @Override public void onActivitySaveInstanceState(Activity owner, Bundle state) {}
}
