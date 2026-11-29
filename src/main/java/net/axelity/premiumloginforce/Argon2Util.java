package net.axelity.premiumloginforce;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/** Argon2id password/token hashing used by the local security console. */
public final class Argon2Util {
    private static final SecureRandom RANDOM = new SecureRandom();
    private Argon2Util() {}

    public static String hash(String value, int memoryKiB, int iterations, int parallelism) {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        byte[] out = derive(value, salt, memoryKiB, iterations, parallelism, 32);
        return "$plf$argon2id$m=" + memoryKiB + ",t=" + iterations + ",p=" + parallelism + "$"
                + Base64.getUrlEncoder().withoutPadding().encodeToString(salt) + "$"
                + Base64.getUrlEncoder().withoutPadding().encodeToString(out);
    }

    public static boolean verify(String value, String encoded) {
        try {
            if (encoded == null || !encoded.startsWith("$plf$argon2id$")) return false;
            String[] parts = encoded.split("\\$");
            // ["", "plf", "argon2id", params, salt, hash]
            if (parts.length != 6) return false;
            int memory = 65536, iterations = 3, parallelism = 1;
            for (String kv : parts[3].split(",")) {
                String[] p = kv.split("=", 2);
                if (p.length != 2) continue;
                switch (p[0]) {
                    case "m" -> memory = Integer.parseInt(p[1]);
                    case "t" -> iterations = Integer.parseInt(p[1]);
                    case "p" -> parallelism = Integer.parseInt(p[1]);
                }
            }
            byte[] salt = Base64.getUrlDecoder().decode(parts[4]);
            byte[] expected = Base64.getUrlDecoder().decode(parts[5]);
            byte[] actual = derive(value, salt, memory, iterations, parallelism, expected.length);
            return MessageDigest.isEqual(expected, actual);
        } catch (Exception ignored) {
            return false;
        }
    }

    private static byte[] derive(String value, byte[] salt, int memoryKiB, int iterations, int parallelism, int length) {
        int mem = Math.max(8192, Math.min(262144, memoryKiB));
        int it = Math.max(1, Math.min(10, iterations));
        int par = Math.max(1, Math.min(4, parallelism));
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withMemoryAsKB(mem)
                .withIterations(it)
                .withParallelism(par)
                .build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(params);
        byte[] out = new byte[length];
        generator.generateBytes((value == null ? "" : value).getBytes(StandardCharsets.UTF_8), out);
        return out;
    }
}
