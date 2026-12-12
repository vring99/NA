package io.nativeprofile.hwframeworkfixture;

import android.app.Activity;
import android.content.ComponentName;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.provider.MediaStore;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;
import org.json.JSONObject;

/** Collect two actual Android process reports and export measurements through the public Downloads provider. */
public final class MainActivity extends Activity {
    private final JSONObject report = new JSONObject();
    private final AtomicBoolean finished = new AtomicBoolean();
    private final Handler main = new Handler(Looper.getMainLooper());
    private TextView text;
    private boolean bound;
    private String label;

    /** Initialize one explicit measurement run per cold Activity launch. */
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        text = new TextView(this);
        text.setTextSize(12);
        text.setPadding(20, 24, 20, 24);
        text.setTextIsSelectable(true);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(text);
        setContentView(scroll);
        label = getIntent().getStringExtra("run_label");
        if (label == null || !label.matches("[A-Za-z0-9_-]{1,40}")) label = "measurement";
        text.setText("Measuring actual ordinary and isolated processes...");
        new Thread(() -> {
            try {
                report.put("schema", "na-huawei-framework-observations/v1");
                report.put("run_label", label);
                report.put("started_wall_ms", System.currentTimeMillis());
                report.put("ordinary", FrameworkProbe.collect(this));
                main.post(this::startIsolated);
            } catch (Throwable error) {
                finishReport(error);
            }
        }, "ordinary-framework-measurement").start();
    }

    /** Bind the nonexported isolated service after the ordinary process has finished its observations. */
    private void startIsolated() {
        bound = bindService(new Intent(this, IsolatedProbe.class), connection, Context.BIND_AUTO_CREATE);
        if (!bound) finishReport(new IllegalStateException("bindService rejected"));
        main.postDelayed(() -> finishReport(new IllegalStateException("isolated measurement timeout")), 30000);
    }

    private final ServiceConnection connection = new ServiceConnection() {
        /** Ask the actual isolated process for its own read results, without sending a UID or an expected result. */
        @Override public void onServiceConnected(ComponentName name, IBinder remote) {
            new Thread(() -> {
                Parcel request = Parcel.obtain();
                Parcel response = Parcel.obtain();
                try {
                    if (!remote.transact(1, request, response, 0)) throw new IllegalStateException("Binder transaction rejected");
                    response.readException();
                    report.put("isolated", new JSONObject(response.readString()));
                    finishReport(null);
                } catch (Throwable error) {
                    finishReport(error);
                } finally {
                    request.recycle();
                    response.recycle();
                }
            }, "isolated-framework-result").start();
        }

        /** Retain service loss as a failure instead of synthesizing a successful isolated report. */
        @Override public void onServiceDisconnected(ComponentName name) {
            finishReport(new IllegalStateException("isolated service disconnected"));
        }
    };

    /** Export exactly the measured JSON once; incomplete measurements remain explicitly failed. */
    private void finishReport(Throwable error) {
        if (!finished.compareAndSet(false, true)) return;
        new Thread(() -> {
            try {
                report.put("completed_wall_ms", System.currentTimeMillis());
                report.put("complete", error == null);
                if (error != null) report.put("error", error.toString());
                String name = "NA-Huawei-framework-" + label + "-" + System.currentTimeMillis() + ".json";
                ContentValues values = new ContentValues();
                values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
                values.put(MediaStore.MediaColumns.MIME_TYPE, "application/json");
                values.put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/NA-Huawei-framework");
                values.put(MediaStore.MediaColumns.IS_PENDING, 1);
                Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                if (uri == null) throw new IllegalStateException("Downloads insert rejected");
                byte[] bytes = report.toString(2).getBytes(StandardCharsets.UTF_8);
                try (OutputStream output = getContentResolver().openOutputStream(uri, "w")) {
                    if (output == null) throw new IllegalStateException("Downloads stream rejected");
                    output.write(bytes);
                }
                values.clear();
                values.put(MediaStore.MediaColumns.IS_PENDING, 0);
                if (getContentResolver().update(uri, values, null, null) != 1) throw new IllegalStateException("Downloads publication rejected");
                String body = "Download/NA-Huawei-framework/" + name + "\n" + report.toString(2);
                main.post(() -> {
                    if (bound) {
                        unbindService(connection);
                        bound = false;
                    }
                    text.setText(body);
                });
            } catch (Throwable failure) {
                main.post(() -> text.setText("EXPORT FAILED: " + failure));
            }
        }, "framework-report-export").start();
    }
}
