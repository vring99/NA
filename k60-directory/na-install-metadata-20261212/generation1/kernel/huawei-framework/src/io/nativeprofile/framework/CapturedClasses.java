package io.nativeprofile.framework;

/** Routes only the three captured facade classes through an existing application parent loader. */
public final class CapturedClasses extends ClassLoader {
    private final Class<?>[] classes;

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
