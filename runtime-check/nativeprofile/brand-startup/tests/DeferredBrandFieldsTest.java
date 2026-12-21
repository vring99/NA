import android.os.Build;
import io.nativeprofile.startup.DeferredBrand;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Objects;

/** Exercise the real deferred writer with independent ordinary/optional values and absent optional fields. */
public final class DeferredBrandFieldsTest {
    /** Return an existing optional field without substituting a fabricated definition. */
    private static Field optional(String name) throws Exception {
        try {
            return Build.class.getDeclaredField(name);
        } catch (NoSuchFieldException absent) {
            return null;
        }
    }

    /** Fail on either a rejected write or an incorrect read-back value. */
    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    /** Verify both phases against the actual production constructor and write method, without UI timing claims. */
    public static void main(String[] args) throws Exception {
        String[] names = {"BRAND", "MANUFACTURER", "BRAND_FOR_ATTESTATION", "MANUFACTURER_FOR_ATTESTATION"};
        String[] targets = {"target-brand", "target-maker", "explicit-attestation-brand", "explicit-attestation-maker"};
        Field[] fields = new Field[names.length];
        Object[] originals = new Object[names.length];
        for (int i = 0; i < names.length; i++) {
            fields[i] = optional(names[i]);
            if (fields[i] != null) originals[i] = fields[i].get(null);
        }
        Constructor<DeferredBrand> constructor = DeferredBrand.class.getDeclaredConstructor(
            String.class, String.class, String.class, String.class);
        constructor.setAccessible(true);
        DeferredBrand writer = constructor.newInstance((Object[]) targets);
        DeferredBrand.class.getDeclaredMethod("start", String.class, String.class, String.class, String.class, String.class);
        Method write = DeferredBrand.class.getDeclaredMethod("write", boolean.class, String.class);
        write.setAccessible(true);
        require(Boolean.TRUE.equals(write.invoke(writer, true, "host_configured")), "configured write failed");
        for (int i = 0; i < names.length; i++)
            if (fields[i] != null) require(Objects.equals(targets[i], fields[i].get(null)), names[i] + " lost its distinct target");
        require(Boolean.TRUE.equals(write.invoke(writer, false, "host_original")), "original write failed");
        for (int i = 0; i < names.length; i++)
            if (fields[i] != null) require(Objects.equals(originals[i], fields[i].get(null)), names[i] + " lost its original value");
        System.out.println("PASS deferred ordinary/optional field writes, read-back and original restoration");
    }
}
