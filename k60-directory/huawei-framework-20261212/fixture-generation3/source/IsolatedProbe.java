package io.nativeprofile.hwframeworkfixture;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;

/** Run the same independent measurements in Android's real isolated Service process. */
public final class IsolatedProbe extends Service {
    /** Return a private Binder endpoint; the platform, not the fixture, chooses this process's UID and domain. */
    @Override public IBinder onBind(Intent intent) {
        return new Binder() {
            /** Measure under the current Binder thread's real identity and return the exact JSON result. */
            @Override protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
                if (code != 1) return super.onTransact(code, data, reply, flags);
                reply.writeNoException();
                try {
                    reply.writeString(FrameworkProbe.collect(IsolatedProbe.this).toString());
                } catch (Throwable error) {
                    reply.writeString("{\"error\":" + org.json.JSONObject.quote(error.toString()) + "}");
                }
                return true;
            }
        };
    }
}
