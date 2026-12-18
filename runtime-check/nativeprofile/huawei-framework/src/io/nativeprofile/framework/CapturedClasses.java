package io.nativeprofile.framework;

/** Routes only the three captured facade classes through an existing application parent loader. */
public final class CapturedClasses extends ClassLoader {
    private static volatile String configuredBrand;
    private static int configuredSdk;
    private static int configuredSubSdk;
    private final Class<?>[] classes;

    /** Publish values once in this explicitly loaded class; the volatile brand publishes both preceding integers. */
    public static synchronized void configure(String brand, int sdk, int subSdk) {
        if (configuredBrand != null) throw new IllegalStateException("Framework metadata is already configured");
        if (brand == null || brand.isEmpty() || sdk < 0 || subSdk < 0) {
            throw new IllegalArgumentException("Invalid framework metadata");
        }
        configuredSdk = sdk;
        configuredSubSdk = subSdk;
        configuredBrand = brand;
    }

    /** Reject premature facade initialization instead of exposing unconfigured default values. */
    private static String configured() {
        String value = configuredBrand;
        if (value == null) throw new IllegalStateException("Framework metadata is not configured");
        return value;
    }

    /** Supply the selected brand to the facade's ordinary Java static initializer. */
    public static String osBrand() {
        return configured();
    }

    /** Supply the selected SDK to the facade's ordinary Java static initializer. */
    public static int emuiSdk() {
        configured();
        return configuredSdk;
    }

    /** Supply the selected sub-SDK to the facade's ordinary Java static initializer. */
    public static int emuiSubSdk() {
        configured();
        return configuredSubSdk;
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
