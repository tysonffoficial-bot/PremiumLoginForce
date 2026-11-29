package net.axelity.premiumloginforce;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermission;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/** Encrypted, authenticated backups of the complete PremiumLoginForce security state. */
public final class BackupManager {
    private static final byte[] MAGIC = new byte[]{'P','L','F','B','5',0};
    private static final byte[] AAD = "PremiumLoginForce:backup:v5".getBytes(StandardCharsets.UTF_8);
    private static final Set<String> ALLOWED = Set.of(
            "config.yml", "gui.yml", "web.yml", "notifications.yml", "critical-alerts.yml", "security.yml", "pending.yml", "master.key",
            "devices.yml", "sessions.yml", "password-state.yml", "reconnect.yml", "key-rotation.yml"
    );

    private final PremiumLoginForce plugin;
    private final AuditLogger audit;
    private final SecureRandom random = new SecureRandom();
    private final File backupDir;
    private final File keyFile;
    private final byte[] backupKey;

    public BackupManager(PremiumLoginForce plugin, AuditLogger audit) throws Exception {
        this.plugin = plugin;
        this.audit = audit;
        this.backupDir = new File(plugin.getDataFolder(), "backups");
        if (!backupDir.exists()) backupDir.mkdirs();
        this.keyFile = new File(plugin.getDataFolder(), "backup-recovery.key");
        this.backupKey = loadOrCreateKey();
    }

    private byte[] loadOrCreateKey() throws Exception {
        byte[] key;
        if (keyFile.isFile()) {
            key = Base64.getDecoder().decode(Files.readString(keyFile.toPath(), StandardCharsets.UTF_8).trim());
        } else {
            key = new byte[32]; random.nextBytes(key);
            Files.writeString(keyFile.toPath(), Base64.getEncoder().encodeToString(key), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            harden(keyFile.toPath());
        }
        if (key.length != 32) throw new IllegalStateException("backup-recovery.key invalida");
        return key;
    }

    private void harden(Path path) {
        try { Files.setPosixFilePermissions(path, EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)); }
        catch (Exception ignored) {}
    }

    public Result create(String actor) {
        try {
            plugin.saveAllState();
            byte[] zip = zipState();
            byte[] encrypted = encrypt(zip);
            String name = "plf-" + LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")) + ".plfb";
            File out = new File(backupDir, name);
            Files.write(out.toPath(), encrypted, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            prune();
            audit.log("BACKUP_CREATE", actor, "-", "file=" + name + " bytes=" + encrypted.length);
            return new Result(true, name, encrypted.length, "ok");
        } catch (Exception ex) {
            audit.log("BACKUP_FAIL", actor, "-", "error=" + safe(ex.getMessage()));
            return new Result(false, "-", 0L, safe(ex.getMessage()));
        }
    }

    private byte[] zipState() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes, StandardCharsets.UTF_8)) {
            for (String name : ALLOWED) {
                File file = new File(plugin.getDataFolder(), name);
                if (!file.isFile()) continue;
                ZipEntry entry = new ZipEntry(name);
                entry.setTime(file.lastModified());
                zip.putNextEntry(entry);
                Files.copy(file.toPath(), zip);
                zip.closeEntry();
            }
            // language packs are configuration, but never include logs or database credentials beyond config.yml.
            File langDir = new File(plugin.getDataFolder(), "lang");
            if (langDir.isDirectory()) addDirectory(zip, langDir, "lang/", 3_000_000L);
            // Standalone credentials and encrypted 2FA material must be included in
            // encrypted backups, together with master.key, or accounts are lost.
            File authDir = new File(plugin.getDataFolder(), "standalone-accounts");
            if (authDir.isDirectory()) addDirectory(zip, authDir, "standalone-accounts/", 12_000_000L);
        }
        return bytes.toByteArray();
    }

    private void addDirectory(ZipOutputStream zip, File dir, String prefix, long maxTotal) throws IOException {
        long total = 0L;
        File[] files = dir.listFiles((d, n) -> n.endsWith(".yml"));
        if (files == null) return;
        Arrays.sort(files, Comparator.comparing(File::getName));
        for (File f : files) {
            if (!f.isFile()) continue;
            total += f.length(); if (total > maxTotal) throw new IOException("Backup directory size limit reached: " + prefix);
            zip.putNextEntry(new ZipEntry(prefix + f.getName()));
            Files.copy(f.toPath(), zip); zip.closeEntry();
        }
    }

    private byte[] encrypt(byte[] plain) throws Exception {
        byte[] nonce = new byte[12]; random.nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(backupKey, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(AAD);
        byte[] ciphertext = cipher.doFinal(plain);
        ByteArrayOutputStream out = new ByteArrayOutputStream(MAGIC.length + nonce.length + ciphertext.length);
        out.write(MAGIC); out.write(nonce); out.write(ciphertext);
        return out.toByteArray();
    }

    private byte[] decrypt(byte[] packed) throws Exception {
        if (packed.length < MAGIC.length + 12 + 16) throw new IOException("backup demasiado pequeno");
        for (int i=0;i<MAGIC.length;i++) if (packed[i] != MAGIC[i]) throw new IOException("cabecera PLFB5 invalida");
        byte[] nonce = Arrays.copyOfRange(packed, MAGIC.length, MAGIC.length + 12);
        byte[] ciphertext = Arrays.copyOfRange(packed, MAGIC.length + 12, packed.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(backupKey, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(AAD);
        return cipher.doFinal(ciphertext);
    }

    public Result verify(String fileName) {
        File file = resolve(fileName);
        if (file == null || !file.isFile()) return new Result(false, fileName, 0, "not-found");
        try {
            byte[] zipBytes = decrypt(Files.readAllBytes(file.toPath()));
            int entries = 0;
            try (ZipInputStream zin = new ZipInputStream(new ByteArrayInputStream(zipBytes), StandardCharsets.UTF_8)) {
                while (zin.getNextEntry() != null) { entries++; zin.closeEntry(); }
            }
            return new Result(true, file.getName(), file.length(), "entries=" + entries);
        } catch (Exception ex) {
            return new Result(false, file.getName(), file.length(), safe(ex.getMessage()));
        }
    }

    /** Restores configuration/security files. Caller must require console + lockdown + empty server. Full restart required. */
    public Result restore(String fileName, String actor) {
        File file = resolve(fileName);
        if (file == null || !file.isFile()) return new Result(false, fileName, 0, "not-found");
        try {
            byte[] zipBytes = decrypt(Files.readAllBytes(file.toPath()));
            Path root = plugin.getDataFolder().toPath().toAbsolutePath().normalize();
            Path staging = root.resolve("restore-staging-v5");
            if (Files.exists(staging)) deleteRecursive(staging);
            Files.createDirectories(staging);
            try (ZipInputStream zin = new ZipInputStream(new ByteArrayInputStream(zipBytes), StandardCharsets.UTF_8)) {
                ZipEntry entry;
                while ((entry = zin.getNextEntry()) != null) {
                    String name = entry.getName().replace('\\','/');
                    if (!(ALLOWED.contains(name) || (name.startsWith("lang/") && name.endsWith(".yml"))
                            || name.matches("standalone-accounts/[0-9a-fA-F-]{36}\\.yml"))) continue;
                    Path dest = staging.resolve(name).normalize();
                    if (!dest.startsWith(staging)) throw new IOException("zip-slip blocked");
                    Files.createDirectories(dest.getParent());
                    Files.copy(zin, dest, StandardCopyOption.REPLACE_EXISTING);
                    zin.closeEntry();
                }
            }
            // Preserve an automatic pre-restore backup first.
            Result pre = create("SYSTEM_PRE_RESTORE");
            if (!pre.success) throw new IOException("pre-restore backup failed: " + pre.message);
            try (var walk = Files.walk(staging)) {
                for (Path src : walk.sorted().toList()) {
                    if (Files.isDirectory(src)) continue;
                    Path rel = staging.relativize(src);
                    Path dest = root.resolve(rel).normalize();
                    if (!dest.startsWith(root)) throw new IOException("restore path rejected");
                    Files.createDirectories(dest.getParent());
                    Files.copy(src, dest, StandardCopyOption.REPLACE_EXISTING);
                }
            }
            deleteRecursive(staging);
            audit.log("BACKUP_RESTORE", actor, "-", "file=" + file.getName() + " restartRequired=true");
            return new Result(true, file.getName(), file.length(), "restart-required");
        } catch (Exception ex) {
            audit.log("BACKUP_RESTORE_FAIL", actor, "-", "file=" + fileName + " error=" + safe(ex.getMessage()));
            return new Result(false, fileName, 0, safe(ex.getMessage()));
        }
    }

    public List<String> list() {
        File[] files = backupDir.listFiles((d,n) -> n.endsWith(".plfb"));
        if (files == null) return List.of();
        Arrays.sort(files, Comparator.comparingLong(File::lastModified).reversed());
        List<String> out = new ArrayList<>();
        for (File f : files) out.add(f.getName());
        return out;
    }

    public int prune() {
        int keep = Math.max(2, plugin.getConfig().getInt("backups.retention", 12));
        File[] files = backupDir.listFiles((d,n) -> n.endsWith(".plfb"));
        if (files == null || files.length <= keep) return 0;
        Arrays.sort(files, Comparator.comparingLong(File::lastModified).reversed());
        int removed = 0;
        for (int i=keep;i<files.length;i++) if (files[i].delete()) removed++;
        return removed;
    }

    private File resolve(String name) {
        if (name == null || !name.matches("[A-Za-z0-9._-]+\\.plfb")) return null;
        File f = new File(backupDir, name);
        try {
            String root = backupDir.getCanonicalPath() + File.separator;
            if (!f.getCanonicalPath().startsWith(root)) return null;
        } catch (IOException e) { return null; }
        return f;
    }

    private void deleteRecursive(Path root) throws IOException {
        if (!Files.exists(root)) return;
        try (var walk = Files.walk(root)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
        }
    }

    public File backupDirectory() { return backupDir; }
    public boolean keyHealthy() { return keyFile.isFile() && keyFile.length() >= 40; }
    private String safe(String s) { return s == null ? "unknown" : s.replace('\n',' ').replace('\r',' ').substring(0, Math.min(300, s.length())); }

    public record Result(boolean success, String file, long bytes, String message) {}
}
