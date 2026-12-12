package com.huawei.android.os;

import android.os.Process;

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

    /** Hold captured SDK metadata; nonconstant initialization permits publication before application use. */
    public static final class VERSION {
        public static final int EMUI_SDK_INT = Integer.parseInt("0");
        public static final int EMUI_SUB_SDK_INT = Integer.parseInt("0");

        /** Prevent construction of this static version metadata holder. */
        private VERSION() {}
    }
}
