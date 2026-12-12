package io.nativeprofile.framework;

/** Routes only the three captured facade classes through an existing application parent loader. */
public final class CapturedClasses extends ClassLoader {
    private static volatile Metadata metadata;
    private final Class<?>[] classes;

    /** Keep one immutable configuration available before the public facade classes initialize. */
    private static final class Metadata {
        final String brand;
        final int sdk;
        final int subSdk;

        /** Capture the validated values without modifying any initialized final field. */
        Metadata(String brand, int sdk, int subSdk) {
            this.brand = brand;
            this.sdk = sdk;
            this.subSdk = subSdk;
        }
    }

    /** Publish selected metadata once, before any facade static initializer reads it. */
    public static synchronized void configure(String brand, int sdk, int subSdk) {
        if (metadata != null) throw new IllegalStateException("Framework metadata is already configured");
        if (brand == null || brand.isEmpty() || sdk < 0 || subSdk < 0) {
            throw new IllegalArgumentException("Invalid framework metadata");
        }
        metadata = new Metadata(brand, sdk, subSdk);
    }

    /** Reject premature facade initialization instead of exposing unconfigured default values. */
    private static Metadata configured() {
        Metadata value = metadata;
        if (value == null) throw new IllegalStateException("Framework metadata is not configured");
        return value;
    }

    /** Supply the selected brand to the facade's ordinary Java static initializer. */
    public static String osBrand() {
        return configured().brand;
    }

    /** Supply the selected SDK to the facade's ordinary Java static initializer. */
    public static int emuiSdk() {
        return configured().sdk;
    }

    /** Supply the selected sub-SDK to the facade's ordinary Java static initializer. */
    public static int emuiSubSdk() {
        return configured().subSdk;
    }

    /** Retain captured identities and preserve the original bootstrap parent for every other class. */
    public CapturedClasses(ClassLoader parent, Class<?>[] classes) {
        super(parent);
        if (classes == null || classes.length != 3) {
            throw new IllegalArgumentException("Three captured classes are required");
        }
        this.classes = classes.clone();
    }

    /** Return the retained facade identity and delegate all ordinary classes through the original parent. */
    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        for (Class<?> candidate : classes) {
            if (candidate != null && candidate.getName().equals(name)) {
                return candidate;
            }
        }
        return super.loadClass(name, resolve);
    }
}
