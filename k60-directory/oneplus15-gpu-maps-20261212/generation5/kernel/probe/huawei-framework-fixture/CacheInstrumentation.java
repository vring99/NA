package io.nativeprofile.hwframeworkfixture;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Process;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.json.JSONObject;

/** Observe hidden SDK caches only during an explicitly requested platform instrumentation diagnostic. */
public final class CacheInstrumentation extends Instrumentation {
    /** Start the diagnostic in the ordinary app process; instrumented isolated services keep their normal lifecycle. */
    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        if (Process.myUid() % 100000 < 90000) start();
    }

    /** Retain actual ordinary and isolated observations, clearly labelled separately from normal application tests. */
    @Override public void onStart() {
        Context target = getTargetContext();
        JSONObject report = new JSONObject();
        CountDownLatch completed = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        ServiceConnection connection = new ServiceConnection() {
            /** Ask the real isolated service to report its own reads; never provide expected values. */
            @Override public void onServiceConnected(ComponentName name, IBinder remote) {
                Parcel request = Parcel.obtain();
                Parcel response = Parcel.obtain();
                try {
                    if (!remote.transact(1, request, response, 0)) throw new IllegalStateException("Binder rejected");
                    response.readException();
                    report.put("isolated", new JSONObject(response.readString()));
                } catch (Throwable error) {
                    failure.set(error);
                } finally {
                    request.recycle();
                    response.recycle();
                    completed.countDown();
                }
            }

            /** Preserve loss of the measured service as a failed diagnostic. */
            @Override public void onServiceDisconnected(ComponentName name) {
                failure.set(new IllegalStateException("Isolated service disconnected"));
                completed.countDown();
            }
        };
        boolean bound = false;
        boolean success = false;
        try {
            report.put("schema", "na-sdk-cache-instrumentation/v1");
            report.put("diagnostic_only", true);
            report.put("platform_hidden_api_checks_disabled_for_instrumentation", true);
            report.put("ordinary", FrameworkProbe.collect(target));
            bound = target.bindService(new Intent(target, IsolatedProbe.class), connection, Context.BIND_AUTO_CREATE);
            if (!bound || !completed.await(25, TimeUnit.SECONDS)) throw new IllegalStateException("Isolated diagnostic timeout");
            if (failure.get() != null) throw failure.get();
            report.put("complete", true);
            success = true;
        } catch (Throwable error) {
            try {
                report.put("complete", false);
                report.put("error", error.toString());
            } catch (Exception ignored) {}
        } finally {
            if (bound) target.unbindService(connection);
        }
        Bundle result = new Bundle();
        result.putString("na_diagnostic_base64", Base64.encodeToString(
            report.toString().getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP));
        finish(success ? Activity.RESULT_OK : Activity.RESULT_CANCELED, result);
    }
}
