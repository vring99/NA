package com.huawei.system;

import io.nativeprofile.framework.CapturedClasses;

/** Supply the explicitly configured OS-brand API only in a selected process that lacks the native class. */
public final class BuildEx {
    private static final String brand = CapturedClasses.osBrand();

    /** Prevent construction of this static metadata API. */
    private BuildEx() {}

    /** Return the captured metadata published before the selected application starts. */
    public static String getOsBrand() {
        return brand;
    }
}
