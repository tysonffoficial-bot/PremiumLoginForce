package net.axelity.premiumloginforce;

import java.util.ArrayList;
import java.util.List;

/** Fast deterministic self-tests for the security primitives shipped by PLF. */
public final class SecuritySelfTest {
    private final CryptoUtil crypto;
    private final AuditLogger audit;

    public SecuritySelfTest(CryptoUtil crypto, AuditLogger audit) {
        this.crypto = crypto;
        this.audit = audit;
    }

    public Result run(boolean includeArgon2) {
        List<String> failures = new ArrayList<>();
        try {
            String value = "plf-selftest-" + System.nanoTime();
            String enc = crypto.encrypt(value);
            String dec = crypto.decrypt(enc);
            if (!value.equals(dec)) failures.add("AES-256-GCM roundtrip");
        } catch (Throwable t) { failures.add("AES-256-GCM: " + safe(t)); }

        try {
            String a = crypto.hmacHex("selftest", "Axelity");
            String b = crypto.hmacHex("selftest", "Axelity");
            if (!crypto.constantTimeEquals(a, b) || a.length() != 64) failures.add("HMAC-SHA256");
        } catch (Throwable t) { failures.add("HMAC-SHA256: " + safe(t)); }

        try {
            // RFC-style deterministic TOTP check. Counter 1 with the canonical SHA-1 test secret -> 287082 (6 digits).
            String code = TotpUtil.generate("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1L);
            if (!"287082".equals(code)) failures.add("TOTP-RFC vector (got " + code + ")");
        } catch (Throwable t) { failures.add("TOTP: " + safe(t)); }

        if (includeArgon2) {
            try {
                String hash = Argon2Util.hash("PremiumLoginForce", 8192, 1, 1);
                if (!Argon2Util.verify("PremiumLoginForce", hash) || Argon2Util.verify("wrong", hash)) failures.add("Argon2id");
            } catch (Throwable t) { failures.add("Argon2id: " + safe(t)); }
        }

        try {
            AuditLogger.Verification verification = audit.verifyCurrentLog();
            if (!verification.valid()) failures.add("Audit chain: " + verification.reason());
        } catch (Throwable t) { failures.add("Audit chain: " + safe(t)); }

        return new Result(failures.isEmpty(), List.copyOf(failures));
    }

    private String safe(Throwable t) {
        String m = t.getMessage();
        if (m == null || m.isBlank()) m = t.getClass().getSimpleName();
        return m.replace('\n', ' ').replace('\r', ' ');
    }

    public record Result(boolean success, List<String> failures) {}
}
