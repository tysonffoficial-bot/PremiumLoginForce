package net.axelity.premiumloginforce;

import javax.crypto.SecretKeyFactory;
import javax.crypto.Mac;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

final class StandalonePasswordUtil {
    private static final SecureRandom RANDOM = new SecureRandom();
    private StandalonePasswordUtil() {}
    static String randomBase32(int bytes) {
        byte[] secret = new byte[bytes]; RANDOM.nextBytes(secret);
        final String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        StringBuilder result = new StringBuilder(); int buffer = 0, bits = 0;
        for (byte value : secret) {
            buffer = (buffer << 8) | (value & 255); bits += 8;
            while (bits >= 5) { bits -= 5; result.append(alphabet.charAt((buffer >>> bits) & 31)); }
        }
        if (bits > 0) result.append(alphabet.charAt((buffer << (5 - bits)) & 31));
        return result.toString();
    }
    static byte[] decodeBase32(String encoded) {
        int buffer = 0, bits = 0, index = 0;
        byte[] out = new byte[encoded.length() * 5 / 8];
        for (char c : encoded.toUpperCase(java.util.Locale.ROOT).toCharArray()) {
            int v = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c);
            if (v < 0) return new byte[0];
            buffer = (buffer << 5) | v; bits += 5;
            if (bits >= 8) { bits -= 8; out[index++] = (byte)(buffer >>> bits); }
        }
        return java.util.Arrays.copyOf(out, index);
    }
    static String hash(char[] password) {
        byte[] salt = new byte[16]; RANDOM.nextBytes(salt);
        return "pbkdf2_sha256$600000$" + Base64.getEncoder().encodeToString(salt) + "$" + Base64.getEncoder().encodeToString(derive(password, salt, 600000));
    }
    static boolean verify(char[] password, String stored) {
        try {
            String[] parts = stored.split("\\$");
            if (parts.length != 4 || !parts[0].equals("pbkdf2_sha256")) return false;
            int iterations = Integer.parseInt(parts[1]);
            if (iterations < 100000 || iterations > 1000000) return false;
            byte[] salt = Base64.getDecoder().decode(parts[2]);
            byte[] expected = Base64.getDecoder().decode(parts[3]);
            return salt.length == 16 && MessageDigest.isEqual(expected, derive(password, salt, iterations));
        } catch (Exception e) { return false; }
    }
    private static byte[] derive(char[] password, byte[] salt, int iterations) {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, 256);
        try { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded(); }
        catch (Exception e) { throw new IllegalStateException("Password hashing failed", e); }
        finally { spec.clearPassword(); }
    }
    static boolean verifyTotp(String secret, String code) {
        if (!code.matches("[0-9]{6}")) return false;
        byte[] key = decodeBase32(secret);
        if (key.length < 10) return false;
        long step = System.currentTimeMillis() / 30000L;
        for (long time = step - 1; time <= step + 1; time++) {
            try {
                Mac hmac = Mac.getInstance("HmacSHA1");
                hmac.init(new SecretKeySpec(key, "HmacSHA1"));
                byte[] result = hmac.doFinal(ByteBuffer.allocate(8).putLong(time).array());
                int offset = result[result.length - 1] & 15;
                int val = ((result[offset] & 0x7f) << 24) | ((result[offset+1] & 255) << 16)
                        | ((result[offset+2] & 255) << 8) | (result[offset+3] & 255);
                String candidate = String.format(java.util.Locale.ROOT, "%06d", val % 1000000);
                if (MessageDigest.isEqual(candidate.getBytes(StandardCharsets.US_ASCII), code.getBytes(StandardCharsets.US_ASCII))) return true;
            } catch (Exception e) { return false; }
        }
        return false;
    }
}
