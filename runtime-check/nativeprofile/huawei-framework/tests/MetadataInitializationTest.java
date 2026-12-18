import com.huawei.android.os.BuildEx.VERSION;
import io.nativeprofile.framework.CapturedClasses;
import java.lang.reflect.Modifier;

/** Exercise ordinary Java initialization of configured final fields on the cloud JVM. */
public final class MetadataInitializationTest {
    /** Fail the cloud build when a public constant or its initialization contract regresses. */
    private static void check(boolean condition, String label) {
        if (!condition) throw new AssertionError(label);
    }

    /** Load identities before configuration, then verify initialized values and the one-time publication rule. */
    public static void main(String[] arguments) throws Exception {
        String brand = arguments[0];
        int sdk = Integer.parseInt(arguments[1]);
        int subSdk = Integer.parseInt(arguments[2]);
        Class.forName("com.huawei.android.os.BuildEx$VERSION", false,
            MetadataInitializationTest.class.getClassLoader());
        Class.forName("com.huawei.system.BuildEx", false,
            MetadataInitializationTest.class.getClassLoader());
        try {
            CapturedClasses.emuiSdk();
            throw new AssertionError("Premature metadata read succeeded");
        } catch (IllegalStateException expected) {
            // A premature helper read must not initialize the public VERSION facade.
        }
        CapturedClasses.configure(brand, sdk, subSdk);
        check(VERSION.EMUI_SDK_INT == sdk, "Direct SDK access");
        check(VERSION.EMUI_SUB_SDK_INT == subSdk, "Direct sub-SDK access");
        check(com.huawei.system.BuildEx.getOsBrand().equals(brand), "Brand initialization");
        for (String name : new String[]{"EMUI_SDK_INT", "EMUI_SUB_SDK_INT"}) {
            int modifiers = VERSION.class.getField(name).getModifiers();
            check(Modifier.isPublic(modifiers) && Modifier.isStatic(modifiers)
                && Modifier.isFinal(modifiers), "Public constant modifiers: " + name);
        }
        check(VERSION.class.getField("EMUI_SDK_INT").getInt(null) == sdk, "Reflective SDK access");
        check(VERSION.class.getField("EMUI_SUB_SDK_INT").getInt(null) == subSdk,
            "Reflective sub-SDK access");
        try {
            CapturedClasses.configure("changed", sdk + 1, subSdk + 1);
            throw new AssertionError("Metadata reconfiguration succeeded");
        } catch (IllegalStateException expected) {
            check(VERSION.EMUI_SDK_INT == sdk && VERSION.EMUI_SUB_SDK_INT == subSdk,
                "Constants remain initialized once");
        }
        System.out.println("PASS Java final-field initialization " + brand + " " + sdk + " " + subSdk
            + "; JVM contract only, Android ART acceptance remains separate");
    }
}
