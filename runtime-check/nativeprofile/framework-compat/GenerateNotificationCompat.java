package io.nativeprofile.framework;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.VersionMap;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x;

/** Generate device-local, additive framework definitions; never ship a copied vendor framework. */
public final class GenerateNotificationCompat {
    private static final String MANAGER = "Landroid/app/NotificationManager;";
    private static final String BUILDER = "Landroid/app/Notification$Builder;";

    /** Hash the complete original input or generated artifact without retaining large JAR bytes. */
    private static String sha256(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = new FileInputStream(file)) {
            byte[] buffer = new byte[32768];
            for (int count; (count = input.read(buffer)) != -1;) digest.update(buffer, 0, count);
        }
        char[] digits = "0123456789abcdef".toCharArray();
        StringBuilder result = new StringBuilder(64);
        for (byte value : digest.digest()) {
            result.append(digits[(value & 255) >>> 4]);
            result.append(digits[value & 15]);
        }
        return result.toString();
    }

    /** Preserve the physical DEX format; a configured SDK must not select a newer, unreadable container format. */
    private static Opcodes originalOpcodes(BufferedInputStream input) throws Exception {
        input.mark(112);
        byte[] header = new byte[8];
        int count = 0;
        while (count < header.length) {
            int read = input.read(header, count, header.length - count);
            if (read < 1) throw new IllegalArgumentException("Truncated framework DEX");
            count += read;
        }
        input.reset();
        if (header[0] != 'd' || header[1] != 'e' || header[2] != 'x' || header[3] != '\n')
            throw new IllegalArgumentException("Unexpected framework DEX");
        int version = Integer.parseInt(new String(header, 4, 3, StandardCharsets.US_ASCII));
        for (int api = 35; api >= 26; --api)
            if (VersionMap.mapApiToDexVersion(api) == version) return Opcodes.forApi(api);
        throw new IllegalArgumentException("Unsupported source DEX version " + version);
    }

    /** Report the real service's absent promoted-notification capability using its normal false result. */
    private static Method unavailable(String owner, String name) {
        return new ImmutableMethod(owner, name, Collections.emptyList(), "Z", AccessFlags.PUBLIC.getValue(),
            Collections.emptySet(), Collections.emptySet(), new ImmutableMethodImplementation(1,
                Arrays.asList(new ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                    new ImmutableInstruction11x(Opcode.RETURN, 0)),
                Collections.emptyList(), Collections.emptyList()));
    }

    /** Ignore an unsupported presentation option while returning the same, otherwise unmodified legacy builder. */
    private static Method optionalSetting(String name, String argument) {
        return new ImmutableMethod(BUILDER, name,
            Collections.singletonList(new ImmutableMethodParameter(argument, Collections.emptySet(), null)),
            BUILDER, AccessFlags.PUBLIC.getValue(), Collections.emptySet(), Collections.emptySet(),
            new ImmutableMethodImplementation(2,
                Collections.singletonList(new ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)),
                Collections.emptyList(), Collections.emptyList()));
    }

    /** Keep existing vendor backports intact; count only methods that are actually absent. */
    private static int addIfMissing(List<Method> methods, Method addition) {
        for (Method method : methods)
            if (method.getName().equals(addition.getName()) &&
                method.getParameterTypes().equals(addition.getParameterTypes()) &&
                method.getReturnType().equals(addition.getReturnType())) return 0;
        methods.add(addition);
        return 1;
    }

    /** Retain all original members, flags and annotations before adding the missing API surface. */
    private static int writeDefinition(ClassDef candidate, Opcodes opcodes, File output) throws Exception {
        ClassDef original = ImmutableClassDef.of(candidate);
        List<Method> methods = new ArrayList<>();
        for (Method method : original.getMethods()) methods.add(method);
        int added;
        if (original.getType().equals(MANAGER)) {
            added = addIfMissing(methods, unavailable(MANAGER, "canPostPromotedNotifications"));
        } else {
            added = addIfMissing(methods, optionalSetting("setShortCriticalText", "Ljava/lang/String;"));
            added += addIfMissing(methods, optionalSetting("setRequestPromotedOngoing", "Z"));
        }
        ClassDef changed = new ImmutableClassDef(original.getType(), original.getAccessFlags(), original.getSuperclass(),
            original.getInterfaces(), original.getSourceFile(), original.getAnnotations(), original.getFields(), methods);
        DexFileFactory.writeDexFile(output.getPath(), new ImmutableDexFile(opcodes, Collections.singletonList(changed)));
        System.out.println("framework_definition owner=" + original.getType() + " added=" + added);
        return added;
    }

    /** Search physical framework DEX entries, then publish hashes for the root-owned startup cache. */
    public static void main(String[] arguments) throws Exception {
        if (arguments.length != 3 || !arguments[2].matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Expected framework JAR, new private output directory and compiler hash");
        File framework = new File(arguments[0]), output = new File(arguments[1]);
        if (!output.isDirectory()) throw new IllegalArgumentException("Private output directory is unavailable");
        String before = sha256(framework);
        Map<String, String> owners = new LinkedHashMap<>();
        owners.put(MANAGER, "NotificationManager.dex");
        owners.put(BUILDER, "NotificationBuilder.dex");
        int added = 0;
        try (ZipFile archive = new ZipFile(framework)) {
            Enumeration<? extends ZipEntry> entries = archive.entries();
            while (entries.hasMoreElements() && !owners.isEmpty()) {
                ZipEntry entry = entries.nextElement();
                if (!entry.getName().matches("classes[0-9]*\\.dex")) continue;
                if (entry.getSize() < 112 || entry.getSize() > 64 * 1024 * 1024)
                    throw new IllegalArgumentException("Unexpected framework entry size");
                try (BufferedInputStream input = new BufferedInputStream(archive.getInputStream(entry))) {
                    Opcodes opcodes = originalOpcodes(input);
                    DexBackedDexFile dex = DexBackedDexFile.fromInputStream(opcodes, input);
                    for (ClassDef cls : dex.getClasses()) {
                        String filename = owners.get(cls.getType());
                        if (filename == null) continue;
                        added += writeDefinition(cls, opcodes, new File(output, filename));
                        owners.remove(cls.getType());
                    }
                }
            }
        }
        if (!owners.isEmpty()) throw new IllegalArgumentException("Required notification classes are absent");
        if (!before.equals(sha256(framework))) throw new IllegalArgumentException("Framework changed during generation");
        String manifest = "{\"protocol\":\"nativeprofile.framework.notifications.v1\",\"source_sha256\":\"" + before +
            "\",\"compiler_sha256\":\"" + arguments[2] + "\",\"added_methods\":" + added +
            ",\"definitions\":{\"NotificationManager.dex\":\"" + sha256(new File(output, "NotificationManager.dex")) +
            "\",\"NotificationBuilder.dex\":\"" + sha256(new File(output, "NotificationBuilder.dex")) + "\"}}\n";
        Files.write(new File(output, "manifest.json").toPath(), manifest.getBytes(StandardCharsets.UTF_8));
        System.out.println("framework_definitions_ready added=" + added);
    }
}
