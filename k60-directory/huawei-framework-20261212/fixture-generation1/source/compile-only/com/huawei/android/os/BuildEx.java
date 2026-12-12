package com.huawei.android.os;
/** Compile-only signatures; none of these classes are packaged in the measurement APK. */
public final class BuildEx {
    /** Compile an actual permission-gated method reference. */
    public static String getUDID() { throw new UnsupportedOperationException(); }
    /** Force genuine static-field reads instead of compiler-inlined constants. */
    public static final class VERSION {
        public static final int EMUI_SDK_INT = Integer.parseInt("0");
        public static final int EMUI_SUB_SDK_INT = Integer.parseInt("0");
    }
}
