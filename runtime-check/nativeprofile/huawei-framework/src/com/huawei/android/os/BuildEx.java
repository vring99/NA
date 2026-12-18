package com.huawei.android.os;

import android.os.Process;
import io.nativeprofile.framework.CapturedClasses;

/** Match the captured ordinary-application framework API without granting access to a hardware identifier. */
public final class BuildEx {
    /** Prevent construction of this static framework facade. */
    private BuildEx() {}

    /** Preserve the reference device's permission denial and report the real calling process UID. */
    public static String getUDID() {
        throw new SecurityException(
            "does not have access udid permission!: Neither user " + Process.myUid()
            + " nor current process has com.huawei.permission.sec.ACCESS_UDID."
        );
    }

    /** Initialize captured constants in Java, preserving final modifiers on ART versions that forbid JNI writes. */
    public static final class VERSION {
        public static final int EMUI_SDK_INT = CapturedClasses.emuiSdk();
        public static final int EMUI_SUB_SDK_INT = CapturedClasses.emuiSubSdk();

        /** Prevent construction of this static version metadata holder. */
        private VERSION() {}
    }
}
