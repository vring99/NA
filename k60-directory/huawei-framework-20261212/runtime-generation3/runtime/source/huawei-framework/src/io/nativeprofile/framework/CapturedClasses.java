package io.nativeprofile.framework;

/** Routes only the three captured facade classes through an existing application parent loader. */
public final class CapturedClasses extends ClassLoader {
    private final Class<?>[] classes;

    /** Retain exact already defined class identities without adding a native callback or another DEX definition. */
    public CapturedClasses(Class<?>[] classes) {
        super(null);
        if (classes == null || classes.length != 3) {
            throw new IllegalArgumentException("Three captured classes are required");
        }
        this.classes = classes.clone();
    }

    /** Return the retained facade identity; ordinary library lookup continues after an explicit miss. */
    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        for (Class<?> candidate : classes) {
            if (candidate != null && candidate.getName().equals(name)) {
                return candidate;
            }
        }
        throw new ClassNotFoundException(name);
    }
}
