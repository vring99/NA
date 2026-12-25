package org.hw.compat;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Routes captured facade classes and optional per-process system service compatibility proxies. */
public final class RuntimeBridge extends ClassLoader implements InvocationHandler {
    private static final int MODE_LOADER = 0;
    private static final int MODE_PACKAGE_MANAGER = 1;
    private static final int MODE_ACTIVITY_MANAGER = 2;
    private static final int MODE_SETTINGS_PROVIDER = 3;

    private static final String[] HUAWEI_FEATURES = new String[] {
        "com.huawei.emui.api.23",
        "com.huawei.software.features.full",
        "com.huawei.system.feature",
        "com.huawei.software.features.huawei",
        "com.huawei.software.features.china",
        "com.huawei.software.features.handset",
    };

    private static volatile String configuredBrand;
    private static int configuredSdk;
    private static int configuredSubSdk;

    private final int mode;
    private final Class<?>[] classes;
    private final Object target;
    private final String deviceName;
    private final String ppsOaid;
    private final String ppsTrackLimit;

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
    public RuntimeBridge(ClassLoader parent, Class<?>[] classes) {
        super(parent);
        if (classes == null || classes.length != 3) {
            throw new IllegalArgumentException("Three captured classes are required");
        }
        this.mode = MODE_LOADER;
        this.classes = classes.clone();
        this.target = null;
        this.deviceName = null;
        this.ppsOaid = null;
        this.ppsTrackLimit = null;
    }

    /** Internal constructor for dynamic interface proxies without introducing extra DEX classes. */
    private RuntimeBridge(int mode, Object target, String deviceName, String ppsOaid, String ppsTrackLimit) {
        super(null);
        this.mode = mode;
        this.classes = null;
        this.target = target;
        this.deviceName = deviceName;
        this.ppsOaid = ppsOaid;
        this.ppsTrackLimit = ppsTrackLimit;
    }

    /** Return the retained facade identity and delegate all ordinary classes through the original parent. */
    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        if (classes != null) {
            for (Class<?> candidate : classes) {
                if (candidate != null && candidate.getName().equals(name)) {
                    return candidate;
                }
            }
        }
        return super.loadClass(name, resolve);
    }

    /** Install per-process IPackageManager and Settings.Global proxies; returns bitmask (1=PM, 2=Settings). */
    public static int installSystemCompat(String deviceName, String ppsOaid, String ppsTrackLimit) {
        int flags = 0;
        try {
            Class<?> atClass = Class.forName("android.app.ActivityThread");
            Method getPm = atClass.getDeclaredMethod("getPackageManager");
            getPm.setAccessible(true);
            Object realPm = getPm.invoke(null);
            if (realPm != null) {
                Class<?> ipmClass = Class.forName("android.content.pm.IPackageManager");
                Object pmProxy = Proxy.newProxyInstance(
                    ipmClass.getClassLoader(),
                    new Class<?>[] { ipmClass },
                    new RuntimeBridge(MODE_PACKAGE_MANAGER, realPm, deviceName, ppsOaid, ppsTrackLimit)
                );
                Field sPmField = atClass.getDeclaredField("sPackageManager");
                sPmField.setAccessible(true);
                sPmField.set(null, pmProxy);
                try {
                    Class<?> pmClass = Class.forName("android.content.pm.PackageManager");
                    Method disableCache = pmClass.getDeclaredMethod("disableHasSystemFeatureCache");
                    disableCache.setAccessible(true);
                    disableCache.invoke(null);
                } catch (Throwable ignored) {
                }
                flags |= 1;
            }
        } catch (Throwable ignored) {
        }
        try {
            Class<?> amClass = Class.forName("android.app.ActivityManager");
            Field singletonField = amClass.getDeclaredField("IActivityManagerSingleton");
            singletonField.setAccessible(true);
            Object singleton = singletonField.get(null);
            if (singleton != null) {
                Method getMethod = Class.forName("android.util.Singleton").getDeclaredMethod("get");
                getMethod.setAccessible(true);
                Object realAm = getMethod.invoke(singleton);
                if (realAm != null) {
                    Class<?> iamClass = Class.forName("android.app.IActivityManager");
                    Object amProxy = Proxy.newProxyInstance(
                        iamClass.getClassLoader(),
                        new Class<?>[] { iamClass },
                        new RuntimeBridge(MODE_ACTIVITY_MANAGER, realAm, deviceName, ppsOaid, ppsTrackLimit)
                    );
                    Field instField = Class.forName("android.util.Singleton").getDeclaredField("mInstance");
                    instField.setAccessible(true);
                    instField.set(singleton, amProxy);
                    flags |= 2;
                }
            }
        } catch (Throwable ignored) {
        }
        return flags;
    }

    /** Check if a feature name matches the Huawei feature set. */
    private static boolean isHuaweiFeature(String name) {
        if (name == null) return false;
        for (String feat : HUAWEI_FEATURES) {
            if (feat.equals(name)) return true;
        }
        return false;
    }

    /** Check if a feature name belongs to host Oplus/OnePlus/OPPO vendor features. */
    private static boolean isHostVendorFeature(String name) {
        if (name == null) return false;
        String lower = name.toLowerCase();
        return lower.contains("oplus") || lower.contains("oneplus") || lower.contains("oppo");
    }

    /** Build a minimal synthetic ApplicationInfo for com.huawei.android.pushagent when absent on host. */
    private static Object makePushAgentAppInfo() {
        try {
            Class<?> aiClass = Class.forName("android.content.pm.ApplicationInfo");
            Object ai = aiClass.getDeclaredConstructor().newInstance();
            aiClass.getField("packageName").set(ai, "com.huawei.android.pushagent");
            aiClass.getField("processName").set(ai, "com.huawei.android.pushagent");
            aiClass.getField("flags").setInt(ai, 1); // ApplicationInfo.FLAG_SYSTEM
            aiClass.getField("enabled").setBoolean(ai, true);
            aiClass.getField("targetSdkVersion").setInt(ai, 34);
            return ai;
        } catch (Throwable ignored) {
            return null;
        }
    }

    /** Build a minimal synthetic PackageInfo for com.huawei.android.pushagent matching Mate 80 metadata. */
    private static Object makePushAgentPackageInfo() {
        try {
            Class<?> piClass = Class.forName("android.content.pm.PackageInfo");
            Object pi = piClass.getDeclaredConstructor().newInstance();
            piClass.getField("packageName").set(pi, "com.huawei.android.pushagent");
            piClass.getField("versionName").set(pi, "11.1.25.303");
            piClass.getField("versionCode").setInt(pi, 110125303);
            try {
                Method setLong = piClass.getMethod("setLongVersionCode", long.class);
                setLong.invoke(pi, 110125303L);
            } catch (Throwable ignored) {
            }
            piClass.getField("applicationInfo").set(pi, makePushAgentAppInfo());
            return pi;
        } catch (Throwable ignored) {
            return null;
        }
    }

    /** Build a Bundle carrying a single Settings value string. */
    private static Object makeSettingsBundle(String value) {
        try {
            Class<?> bundleClass = Class.forName("android.os.Bundle");
            Object bundle = bundleClass.getDeclaredConstructor().newInstance();
            Method putString = bundleClass.getMethod("putString", String.class, String.class);
            putString.invoke(bundle, "value", value);
            return bundle;
        } catch (Throwable ignored) {
            return null;
        }
    }

    /** Rewrite android.hardware.Sensor mName/mVendor from BootClassLoader context to bypass Hidden API restrictions. */
    public static void rewriteSensor(Object sensor) {
        if (sensor == null) return;
        try {
            Class<?> cls = sensor.getClass();
            Field typeField = cls.getDeclaredField("mType");
            Field nameField = cls.getDeclaredField("mName");
            Field vendorField = cls.getDeclaredField("mVendor");
            typeField.setAccessible(true);
            nameField.setAccessible(true);
            vendorField.setAccessible(true);
            int type = typeField.getInt(sensor);
            String newName = null;
            String newVendor = null;
            switch (type) {
                case 1: newName = "acc_s011_001"; newVendor = "011"; break;
                case 2: newName = "mag_s004_001"; newVendor = "004"; break;
                case 3: newName = "orientation"; newVendor = "huawei"; break;
                case 4: newName = "gyro_s011_001"; newVendor = "011"; break;
                case 5: newName = "als_s006_008"; newVendor = "006"; break;
                case 6: newName = "baro_s002_002"; newVendor = "002"; break;
                case 8: newName = "ps_s006_008"; newVendor = "006"; break;
                case 9: newName = "gravity"; newVendor = "huawei"; break;
                case 10: newName = "linear Acceleration"; newVendor = "huawei"; break;
                case 11: newName = "rotation Vector"; newVendor = "huawei"; break;
                case 14: newName = "uncalibrated Magnetic Field"; newVendor = "huawei"; break;
                case 15: newName = "game Rotation Vector"; newVendor = "huawei"; break;
                case 16: newName = "uncalibrated Gyroscope"; newVendor = "huawei"; break;
                case 18: newName = "step Detector"; newVendor = "huawei"; break;
                case 19: newName = "step counter"; newVendor = "huawei"; break;
                case 20: newName = "GeoMag Rotation Vector Sensor"; newVendor = "rgm"; break;
                case 35: newName = "uncalibrated Accelerometer"; newVendor = "huawei"; break;
                case 65554: newName = "color sensor"; newVendor = "huawei"; break;
                default: break;
            }
            if (newName != null && newVendor != null) {
                nameField.set(sensor, newName);
                vendorField.set(sensor, newVendor);
            } else {
                Object vObj = vendorField.get(sensor);
                if (vObj instanceof String) {
                    String vl = ((String) vObj).toLowerCase();
                    if (vl.contains("qti") || vl.contains("qualcomm") || vl.contains("oplus") || vl.contains("oneplus")) {
                        vendorField.set(sensor, "huawei");
                    }
                }
                Object nObj = nameField.get(sensor);
                if (nObj instanceof String) {
                    String nl = ((String) nObj).toLowerCase();
                    if (nl.contains("qti") || nl.contains("qualcomm") || nl.contains("oplus") || nl.contains("oneplus")) {
                        nameField.set(sensor, "huawei sensor " + type);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    /** Dispatch intercepted IPackageManager, IActivityManager, and IContentProvider methods. */
    @Override
    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
        String name = method.getName();
        if (mode == MODE_PACKAGE_MANAGER) {
            if ("hasSystemFeature".equals(name) && args != null && args.length >= 1 && args[0] instanceof String) {
                String feat = (String) args[0];
                if (isHuaweiFeature(feat)) return Boolean.TRUE;
                if (isHostVendorFeature(feat)) return Boolean.FALSE;
            }
            Object result;
            try {
                result = method.invoke(target, args);
            } catch (InvocationTargetException e) {
                throw e.getTargetException();
            }
            if ("getSystemAvailableFeatures".equals(name) && result != null) {
                try {
                    Method getList = result.getClass().getMethod("getList");
                    @SuppressWarnings("unchecked")
                    List<Object> list = (List<Object>) getList.invoke(result);
                    if (list != null) {
                        Class<?> fiClass = Class.forName("android.content.pm.FeatureInfo");
                        Field nameField = fiClass.getField("name");
                        Set<String> present = new HashSet<String>();
                        List<Object> filtered = new ArrayList<Object>(list.size() + HUAWEI_FEATURES.length);
                        for (Object item : list) {
                            if (item == null) continue;
                            String fn = (String) nameField.get(item);
                            if (fn != null && isHostVendorFeature(fn)) continue;
                            if (fn != null) present.add(fn);
                            filtered.add(item);
                        }
                        Constructor<?> fiCtor = fiClass.getDeclaredConstructor();
                        for (String feat : HUAWEI_FEATURES) {
                            if (!present.contains(feat)) {
                                Object fi = fiCtor.newInstance();
                                nameField.set(fi, feat);
                                filtered.add(fi);
                            }
                        }
                        list.clear();
                        list.addAll(filtered);
                        return result;
                    }
                } catch (Throwable ignored) {
                }
            } else if (("getPackageInfo".equals(name) || "getPackageInfoVersioned".equals(name)) &&
                       result == null && args != null && args.length >= 1) {
                String pkg = null;
                if (args[0] instanceof String) {
                    pkg = (String) args[0];
                } else if (args[0] != null) {
                    try {
                        Method getPkg = args[0].getClass().getMethod("getPackageName");
                        Object v = getPkg.invoke(args[0]);
                        if (v instanceof String) pkg = (String) v;
                    } catch (Throwable ignored) {
                    }
                }
                if ("com.huawei.android.pushagent".equals(pkg)) {
                    Object synth = makePushAgentPackageInfo();
                    if (synth != null) return synth;
                }
            } else if ("getApplicationInfo".equals(name) && result == null &&
                       args != null && args.length >= 1 && "com.huawei.android.pushagent".equals(args[0])) {
                Object synth = makePushAgentAppInfo();
                if (synth != null) return synth;
            }
            return result;
        }

        if (mode == MODE_ACTIVITY_MANAGER) {
            Object result;
            try {
                result = method.invoke(target, args);
            } catch (InvocationTargetException e) {
                throw e.getTargetException();
            }
            if ("getContentProvider".equals(name) && result != null && args != null) {
                boolean isSettings = false;
                for (Object arg : args) {
                    if ("settings".equals(arg)) {
                        isSettings = true;
                        break;
                    }
                }
                if (isSettings) {
                    try {
                        Field providerField = result.getClass().getField("provider");
                        Object realProvider = providerField.get(result);
                        if (realProvider != null && !Proxy.isProxyClass(realProvider.getClass())) {
                            Class<?> icpClass = Class.forName("android.content.IContentProvider");
                            Object wrapped = Proxy.newProxyInstance(
                                icpClass.getClassLoader(),
                                new Class<?>[] { icpClass },
                                new RuntimeBridge(MODE_SETTINGS_PROVIDER, realProvider, deviceName, ppsOaid, ppsTrackLimit)
                            );
                            providerField.set(result, wrapped);
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
            return result;
        }

        if (mode == MODE_SETTINGS_PROVIDER) {
            if ("call".equals(name) && args != null) {
                for (int i = 0; i + 1 < args.length; ++i) {
                    if ("GET_global".equals(args[i]) && args[i + 1] instanceof String) {
                        String key = (String) args[i + 1];
                        if ("device_name".equals(key) && deviceName != null) {
                            Object b = makeSettingsBundle(deviceName);
                            if (b != null) return b;
                        } else if ("pps_oaid".equals(key) && ppsOaid != null) {
                            Object b = makeSettingsBundle(ppsOaid);
                            if (b != null) return b;
                        } else if ("pps_track_limit".equals(key) && ppsTrackLimit != null) {
                            Object b = makeSettingsBundle(ppsTrackLimit);
                            if (b != null) return b;
                        }
                        break;
                    }
                }
            }
            try {
                return method.invoke(target, args);
            } catch (InvocationTargetException e) {
                throw e.getTargetException();
            }
        }

        try {
            return method.invoke(target, args);
        } catch (InvocationTargetException e) {
            throw e.getTargetException();
        }
    }
}
