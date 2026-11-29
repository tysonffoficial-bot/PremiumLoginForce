package net.axelity.premiumloginforce;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;

/** Tamper-evident, rotating security audit log. */
public final class AuditLogger {
    private final PremiumLoginForce plugin;
    private final CryptoUtil crypto;
    private final File logFile;
    private final File stateFile;

    public AuditLogger(PremiumLoginForce plugin, CryptoUtil crypto) {
        this.plugin = plugin;
        this.crypto = crypto;
        File dir = new File(plugin.getDataFolder(), "logs");
        if (!dir.exists()) dir.mkdirs();
        this.logFile = new File(dir, "security.log");
        this.stateFile = new File(dir, ".audit-chain");
    }

    public synchronized void log(String action, String actor, String target, String details) {
        if (!plugin.getConfig().getBoolean("audit.enabled", true)) return;
        try {
            rotateIfNeeded();
            String core = ZonedDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME)
                    + " | action=" + safe(action)
                    + " | actor=" + safe(actor)
                    + " | target=" + safe(target)
                    + " | details=" + safe(details);
            String prev = readState();
            String sig = crypto.hmacHex("audit-chain", prev + "|" + core);
            try (FileWriter writer = new FileWriter(logFile, true)) {
                writer.write(core + " | prev=" + prev + " | sig=" + sig + System.lineSeparator());
            }
            Files.writeString(stateFile.toPath(), sig, StandardCharsets.UTF_8);
        } catch (Exception exception) {
            plugin.getLogger().warning("No se pudo escribir security.log: " + exception.getMessage());
        }
    }

    public synchronized Verification verifyCurrentLog() {
        if (!logFile.exists()) return new Verification(true, 0, "empty");
        try {
            String prev = "GENESIS";
            int lines = 0;
            for (String line : Files.readAllLines(logFile.toPath(), StandardCharsets.UTF_8)) {
                if (line.isBlank()) continue;
                int prevAt = line.lastIndexOf(" | prev=");
                int sigAt = line.lastIndexOf(" | sig=");
                if (prevAt < 0 || sigAt < 0 || sigAt <= prevAt) {
                    return new Verification(false, lines, "malformed-line-" + (lines + 1));
                }
                String core = line.substring(0, prevAt);
                String storedPrev = line.substring(prevAt + 8, sigAt);
                String storedSig = line.substring(sigAt + 7);
                if (!crypto.constantTimeEquals(prev, storedPrev)) {
                    return new Verification(false, lines, "chain-break-line-" + (lines + 1));
                }
                String expected = crypto.hmacHex("audit-chain", prev + "|" + core);
                if (!crypto.constantTimeEquals(expected, storedSig)) {
                    return new Verification(false, lines, "signature-failure-line-" + (lines + 1));
                }
                prev = storedSig;
                lines++;
            }
            return new Verification(true, lines, "ok");
        } catch (Exception exception) {
            return new Verification(false, 0, exception.getClass().getSimpleName());
        }
    }

    public synchronized void beginNewEpoch(String reason) {
        try {
            File archiveDir = new File(logFile.getParentFile(), "epochs"); if (!archiveDir.exists()) archiveDir.mkdirs();
            String stamp = java.time.ZonedDateTime.now().format(java.time.format.DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"));
            if (logFile.isFile()) java.nio.file.Files.copy(logFile.toPath(), new File(archiveDir, "security-" + stamp + ".log").toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            if (stateFile.isFile()) java.nio.file.Files.copy(stateFile.toPath(), new File(archiveDir, "audit-chain-" + stamp + ".txt").toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            java.nio.file.Files.writeString(logFile.toPath(), "", java.nio.charset.StandardCharsets.UTF_8);
            java.nio.file.Files.writeString(stateFile.toPath(), "GENESIS", java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) { plugin.getLogger().warning("No se pudo iniciar nuevo epoch de audit: " + e.getMessage()); }
    }


    public synchronized String currentHead() { return readState(); }
    public File currentLogFile() { return logFile; }

    private String readState() {
        try {
            if (stateFile.exists()) {
                String v = Files.readString(stateFile.toPath(), StandardCharsets.UTF_8).trim();
                if (!v.isEmpty()) return v;
            }
        } catch (Exception ignored) {}
        return "GENESIS";
    }

    private void rotateIfNeeded() throws IOException {
        long maxBytes = Math.max(1L, plugin.getConfig().getLong("audit.max-size-mb", 5L)) * 1024L * 1024L;
        if (!logFile.exists() || logFile.length() < maxBytes) return;
        int keep = Math.max(1, Math.min(20, plugin.getConfig().getInt("audit.keep-files", 7)));
        for (int i = keep; i >= 1; i--) {
            File from = i == 1 ? logFile : new File(logFile.getParentFile(), "security.log." + (i - 1));
            File to = new File(logFile.getParentFile(), "security.log." + i);
            if (!from.exists()) continue;
            if (to.exists()) to.delete();
            from.renameTo(to);
        }
        Files.writeString(stateFile.toPath(), "GENESIS", StandardCharsets.UTF_8);
    }

    private String safe(String value) {
        return value == null ? "-" : value.replace('\n', ' ').replace('\r', ' ').replace('|', '/');
    }

    public record Verification(boolean valid, int entries, String reason) {}
}
