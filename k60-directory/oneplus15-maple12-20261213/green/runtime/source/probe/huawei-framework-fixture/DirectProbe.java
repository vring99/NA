package io.nativeprofile.hwframeworkfixture;

/** Compile genuine vendor method and static-field bytecode references; the compile-only stubs are excluded from the APK. */
public final class DirectProbe {
    /** Invoke the vendor method through ordinary DEX resolution. */
    public static String osBrand() { return com.huawei.system.BuildEx.getOsBrand(); }

    /** Read the SDK field through an actual sget instruction rather than an inlined constant. */
    public static int sdk() { return com.huawei.android.os.BuildEx.VERSION.EMUI_SDK_INT; }

    /** Read the sub-SDK field through an actual sget instruction. */
    public static int subSdk() { return com.huawei.android.os.BuildEx.VERSION.EMUI_SUB_SDK_INT; }

    /** Preserve the actual direct-call return value or permission exception. */
    public static String udid() { return com.huawei.android.os.BuildEx.getUDID(); }
}
