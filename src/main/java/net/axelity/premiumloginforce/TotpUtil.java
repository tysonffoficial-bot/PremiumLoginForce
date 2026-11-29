package net.axelity.premiumloginforce;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;

public final class TotpUtil {
    private static final String BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final SecureRandom RANDOM = new SecureRandom();
    private TotpUtil() {}

    public static String generateSecret(int bytes) {
        byte[] raw = new byte[Math.max(20, bytes)];
        RANDOM.nextBytes(raw);
        return base32Encode(raw);
    }

    /** Returns the accepted 30-second counter, or Long.MIN_VALUE when invalid. */
    public static long verifyStep(String secret, String code, int window) {
        if (secret == null || code == null || !code.matches("\\d{6}")) return Long.MIN_VALUE;
        long step = System.currentTimeMillis() / 1000L / 30L;
        int safeWindow = Math.max(0, Math.min(window, 2));
        for (int offset = -safeWindow; offset <= safeWindow; offset++) {
            long candidate = step + offset;
            if (constantTimeDigits(generate(secret, candidate), code)) return candidate;
        }
        return Long.MIN_VALUE;
    }

    private static boolean constantTimeDigits(String expected, String actual) {
        if (expected == null || actual == null || expected.length() != actual.length()) return false;
        int diff = 0;
        for (int i = 0; i < expected.length(); i++) diff |= expected.charAt(i) ^ actual.charAt(i);
        return diff == 0;
    }

    public static String generate(String secret, long timeStep) {
        try {
            byte[] key = base32Decode(secret);
            byte[] data = ByteBuffer.allocate(8).putLong(timeStep).array();
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] hash = mac.doFinal(data);
            int offset = hash[hash.length - 1] & 0x0F;
            int binary = ((hash[offset] & 0x7F) << 24)
                    | ((hash[offset + 1] & 0xFF) << 16)
                    | ((hash[offset + 2] & 0xFF) << 8)
                    | (hash[offset + 3] & 0xFF);
            return String.format(Locale.ROOT, "%06d", binary % 1_000_000);
        } catch (Exception exception) {
            throw new IllegalStateException("No se pudo generar TOTP", exception);
        }
    }

    public static String buildUri(String issuer, String account, String secret) {
        String label = encode(issuer) + "%3A" + encode(account);
        return "otpauth://totp/" + label + "?secret=" + secret + "&issuer=" + encode(issuer)
                + "&algorithm=SHA1&digits=6&period=30";
    }

    private static String encode(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    public static String base32Encode(byte[] data) {
        StringBuilder result = new StringBuilder();
        int buffer = 0;
        int bitsLeft = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                result.append(BASE32.charAt((buffer >> (bitsLeft - 5)) & 31));
                bitsLeft -= 5;
            }
        }
        if (bitsLeft > 0) result.append(BASE32.charAt((buffer << (5 - bitsLeft)) & 31));
        return result.toString();
    }

    public static byte[] base32Decode(String value) {
        String normalized = value.replace("=", "").replace(" ", "").toUpperCase(Locale.ROOT);
        byte[] out = new byte[normalized.length() * 5 / 8 + 1];
        int buffer = 0, bitsLeft = 0, index = 0;
        for (char c : normalized.toCharArray()) {
            int val = BASE32.indexOf(c);
            if (val < 0) throw new IllegalArgumentException("Base32 invalido");
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                out[index++] = (byte) ((buffer >> (bitsLeft - 8)) & 0xFF);
                bitsLeft -= 8;
            }
        }
        byte[] trimmed = new byte[index];
        System.arraycopy(out, 0, trimmed, 0, index);
        return trimmed;
    }
}
