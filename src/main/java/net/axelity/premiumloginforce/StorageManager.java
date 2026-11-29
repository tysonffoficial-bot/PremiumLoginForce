package net.axelity.premiumloginforce;

import org.bukkit.configuration.file.FileConfiguration;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.sql.*;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Storage layer for PremiumLoginForce.
 *
 * YAML remains a local mirror/cache. MYSQL, MARIADB and SQLITE persist the same
 * YAML documents remotely so migrations remain lossless and the security engine
 * does not depend on a database schema per feature.
 */
public final class StorageManager {
    public enum Mode { YAML, MYSQL, MARIADB, SQLITE }

    private final PremiumLoginForce plugin;
    private final CryptoUtil crypto;
    private final ExecutorService writer = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "PremiumLoginForce-Storage");
        t.setDaemon(true);
        return t;
    });
    private final Map<String, String> pendingPayloads = new ConcurrentHashMap<>();
    private final Map<String, File> mirrors = new ConcurrentHashMap<>();
    private final AtomicBoolean drainScheduled = new AtomicBoolean(false);
    private final Object connectionLock = new Object();

    private volatile Mode mode = Mode.YAML;
    private volatile boolean ready = true;
    private volatile String lastError = "none";
    private volatile long lastSuccessfulWrite = 0L;
    private volatile long lastSuccessfulRead = 0L;
    private volatile Connection connection;
    private String instanceId;
    private String table;
    private String jdbcUrl;
    private String username;
    private String password;

    public StorageManager(PremiumLoginForce plugin, CryptoUtil crypto) {
        this.plugin = plugin;
        this.crypto = crypto;
    }

    public void initialize() {
        FileConfiguration c = plugin.getConfig();
        String raw = c.getString("storage.mode", "YAML");
        try { mode = Mode.valueOf(raw == null ? "YAML" : raw.trim().toUpperCase(Locale.ROOT)); }
        catch (IllegalArgumentException ex) {
            plugin.getLogger().warning("Storage mode desconocido '" + raw + "'. Se usara YAML.");
            mode = Mode.YAML;
        }
        instanceId = sanitizeId(c.getString("storage.instance-id", "default"));
        table = sanitizeTable(c.getString("storage.table-prefix", "plf_") + "documents");
        migrateJdbcSecrets();

        if (mode == Mode.YAML) {
            ready = true;
            lastError = "none";
            plugin.getLogger().info("Storage: YAML local");
            return;
        }

        try {
            configureJdbc();
            Class.forName(driverClass());
            ensureSchema();
            ready = true;
            lastError = "none";
            plugin.getLogger().info("Storage: " + mode + " conectado | instance=" + instanceId + " | table=" + table);
        } catch (Exception ex) {
            ready = false;
            lastError = shortError(ex);
            plugin.getLogger().severe("Storage " + mode + " no disponible: " + lastError);
            plugin.getLogger().warning("Se utilizara el mirror YAML local. Corrige database.yml/config.yml y usa /plf storage test.");
        }
    }

    private void configureJdbc() throws Exception {
        FileConfiguration c = plugin.getConfig();
        int connectTimeout = clamp(c.getInt("storage.connection.connect-timeout-ms", 5000), 1000, 30000);
        int socketTimeout = clamp(c.getInt("storage.connection.socket-timeout-ms", 10000), 1000, 60000);
        if (mode == Mode.SQLITE) {
            String relative = c.getString("storage.sqlite.file", "database/premiumloginforce.db");
            File file = new File(plugin.getDataFolder(), relative == null ? "database/premiumloginforce.db" : relative);
            File parent = file.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            jdbcUrl = "jdbc:sqlite:" + file.getAbsolutePath();
            username = "";
            password = "";
            return;
        }

        String root = mode == Mode.MARIADB ? "storage.mariadb" : "storage.mysql";
        String host = c.getString(root + ".host", "127.0.0.1");
        int port = c.getInt(root + ".port", mode == Mode.MARIADB ? 3306 : 3306);
        String database = c.getString(root + ".database", "premiumloginforce");
        username = c.getString(root + ".username", "root");
        password = readSecret(root + ".password", root + ".password-encrypted");
        boolean ssl = c.getBoolean(root + ".ssl", true);
        boolean verify = c.getBoolean(root + ".verify-server-certificate", true);
        boolean local = isLocalHost(host);
        if (!local && c.getBoolean("storage.security.require-tls-for-remote", true) && !ssl)
            throw new SQLException("Remote SQL requires TLS by storage.security.require-tls-for-remote");
        if (!local && c.getBoolean("storage.security.require-verified-tls-for-remote", true) && (!ssl || !verify))
            throw new SQLException("Remote SQL requires verified TLS/hostname validation");

        if (mode == Mode.MARIADB) {
            String sslMode = !ssl ? "disable" : (verify ? "verify-full" : "trust");
            jdbcUrl = "jdbc:mariadb://" + host + ":" + port + "/" + database
                    + "?sslMode=" + sslMode
                    + "&connectTimeout=" + connectTimeout
                    + "&socketTimeout=" + socketTimeout
                    + "&tcpKeepAlive=true";
        } else {
            String sslMode = !ssl ? "DISABLED" : (verify ? "VERIFY_IDENTITY" : "REQUIRED");
            jdbcUrl = "jdbc:mysql://" + host + ":" + port + "/" + database
                    + "?sslMode=" + sslMode
                    + "&connectTimeout=" + connectTimeout
                    + "&socketTimeout=" + socketTimeout
                    + "&tcpKeepAlive=true&characterEncoding=UTF-8&serverTimezone=UTC";
        }
    }

    private synchronized void migrateJdbcSecrets() {
        boolean changed = false;
        for (String root : new String[]{"storage.mysql", "storage.mariadb"}) {
            String plain = plugin.getConfig().getString(root + ".password", "");
            String encrypted = plugin.getConfig().getString(root + ".password-encrypted", "");
            if (plain == null || plain.isBlank() || plain.startsWith("CAMBIA_") || "change-me".equalsIgnoreCase(plain)) continue;
            if (encrypted == null || encrypted.isBlank()) plugin.getConfig().set(root + ".password-encrypted", crypto.encrypt(plain));
            plugin.getConfig().set(root + ".password", "");
            changed = true;
        }
        if (changed) {
            plugin.saveConfig();
            plugin.getLogger().info("Storage: credenciales SQL migradas a AES-256-GCM.");
        }
    }

    private String readSecret(String plainPath, String encryptedPath) {
        String encrypted = plugin.getConfig().getString(encryptedPath, "");
        if (encrypted != null && !encrypted.isBlank()) {
            String clear = crypto.decrypt(encrypted);
            if (clear != null) return clear;
        }
        String plain = plugin.getConfig().getString(plainPath, "");
        return plain == null ? "" : plain;
    }

    private boolean isLocalHost(String host) {
        if (host == null) return false;
        String h = host.trim().toLowerCase(Locale.ROOT);
        return h.equals("127.0.0.1") || h.equals("localhost") || h.equals("::1") || h.equals("0:0:0:0:0:0:0:1");
    }

    private String driverClass() {
        return switch (mode) {
            case MYSQL -> "com.mysql.cj.jdbc.Driver";
            case MARIADB -> "org.mariadb.jdbc.Driver";
            case SQLITE -> "org.sqlite.JDBC";
            case YAML -> "";
        };
    }

    private Connection getConnection() throws SQLException {
        synchronized (connectionLock) {
            if (connection != null) {
                try {
                    if (!connection.isClosed() && connection.isValid(2)) return connection;
                } catch (Throwable ignored) {}
                closeConnection();
            }
            connection = (username == null || username.isEmpty())
                    ? DriverManager.getConnection(jdbcUrl)
                    : DriverManager.getConnection(jdbcUrl, username, password == null ? "" : password);
            if (mode == Mode.SQLITE) {
                try (Statement s = connection.createStatement()) {
                    s.execute("PRAGMA journal_mode=WAL");
                    s.execute("PRAGMA synchronous=FULL");
                    s.execute("PRAGMA busy_timeout=5000");
                }
            }
            return connection;
        }
    }

    private void ensureSchema() throws SQLException {
        String ddl;
        if (mode == Mode.SQLITE) {
            ddl = "CREATE TABLE IF NOT EXISTS " + table + " ("
                    + "instance_id TEXT NOT NULL, document_key TEXT NOT NULL, payload TEXT NOT NULL, "
                    + "checksum TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(instance_id, document_key))";
        } else {
            ddl = "CREATE TABLE IF NOT EXISTS " + table + " ("
                    + "instance_id VARCHAR(64) NOT NULL, document_key VARCHAR(32) NOT NULL, payload LONGTEXT NOT NULL, "
                    + "checksum CHAR(64) NOT NULL, updated_at BIGINT NOT NULL, PRIMARY KEY(instance_id, document_key)) "
                    + "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci";
        }
        try (Statement s = getConnection().createStatement()) { s.executeUpdate(ddl); }
    }

    /**
     * Called before the YAML file is loaded by the normal security engine.
     * Database wins if it has a valid document; otherwise the local YAML is imported.
     */
    public synchronized void bootstrap(String documentKey, File mirrorFile) {
        mirrors.put(documentKey, mirrorFile);
        if (mode == Mode.YAML) return;
        if (!ready) return;
        try {
            String remote = readDocument(documentKey);
            if (remote != null) {
                File parent = mirrorFile.getParentFile();
                if (parent != null && !parent.exists()) parent.mkdirs();
                Files.writeString(mirrorFile.toPath(), remote, StandardCharsets.UTF_8);
                lastSuccessfulRead = System.currentTimeMillis();
                plugin.getLogger().info("Storage: cargado '" + documentKey + "' desde " + mode + ".");
                return;
            }
            if (mirrorFile.isFile() && mirrorFile.length() > 0) {
                String local = Files.readString(mirrorFile.toPath(), StandardCharsets.UTF_8);
                writeDocument(documentKey, local);
                plugin.getLogger().info("Storage: importado mirror local '" + documentKey + "' hacia " + mode + ".");
            }
        } catch (Exception ex) {
            markFailure(ex);
        }
    }

    public void queueMirrorSave(String documentKey, File mirrorFile) {
        mirrors.put(documentKey, mirrorFile);
        if (mode == Mode.YAML || !ready) return;
        try {
            String payload = Files.readString(mirrorFile.toPath(), StandardCharsets.UTF_8);
            pendingPayloads.put(documentKey, payload);
            drainAsync();
        } catch (Exception ex) {
            markFailure(ex);
        }
    }

    private void drainAsync() {
        if (!drainScheduled.compareAndSet(false, true)) return;
        writer.execute(() -> {
            try {
                while (!pendingPayloads.isEmpty()) {
                    for (String key : pendingPayloads.keySet()) {
                        String payload = pendingPayloads.remove(key);
                        if (payload == null) continue;
                        try { writeDocument(key, payload); }
                        catch (Exception ex) { markFailure(ex); pendingPayloads.put(key, payload); return; }
                    }
                }
            } finally {
                drainScheduled.set(false);
                if (!pendingPayloads.isEmpty() && ready) drainAsync();
            }
        });
    }

    private String readDocument(String key) throws SQLException {
        String sql = "SELECT payload, checksum FROM " + table + " WHERE instance_id=? AND document_key=?";
        try (PreparedStatement ps = getConnection().prepareStatement(sql)) {
            ps.setString(1, instanceId);
            ps.setString(2, key);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                String payload = rs.getString(1);
                String checksum = rs.getString(2);
                String expected = checksum(key, payload);
                if (!crypto.constantTimeEquals(expected, checksum)) {
                    throw new SQLException("Checksum/HMAC invalido para documento " + key);
                }
                return payload;
            }
        }
    }

    private void writeDocument(String key, String payload) throws SQLException {
        if (mode == Mode.YAML) return;
        ensureSchema();
        String sql;
        if (mode == Mode.SQLITE) {
            sql = "INSERT INTO " + table + " (instance_id,document_key,payload,checksum,updated_at) VALUES (?,?,?,?,?) "
                    + "ON CONFLICT(instance_id,document_key) DO UPDATE SET payload=excluded.payload,checksum=excluded.checksum,updated_at=excluded.updated_at";
        } else {
            sql = "INSERT INTO " + table + " (instance_id,document_key,payload,checksum,updated_at) VALUES (?,?,?,?,?) "
                    + "ON DUPLICATE KEY UPDATE payload=?,checksum=?,updated_at=?";
        }
        try (PreparedStatement ps = getConnection().prepareStatement(sql)) {
            String safePayload = payload == null ? "" : payload;
            String sig = checksum(key, safePayload);
            long now = System.currentTimeMillis();
            ps.setString(1, instanceId);
            ps.setString(2, key);
            ps.setString(3, safePayload);
            ps.setString(4, sig);
            ps.setLong(5, now);
            if (mode != Mode.SQLITE) {
                ps.setString(6, safePayload);
                ps.setString(7, sig);
                ps.setLong(8, now);
            }
            ps.executeUpdate();
        }
        ready = true;
        lastError = "none";
        lastSuccessfulWrite = System.currentTimeMillis();
    }

    private String checksum(String key, String payload) {
        return crypto.hmacHex("storage:" + instanceId + ":" + key, payload == null ? "" : payload);
    }

    public TestResult testConnection() {
        if (mode == Mode.YAML) return new TestResult(true, "YAML", 0L, "local");
        long start = System.nanoTime();
        try {
            configureJdbc();
            Class.forName(driverClass());
            Connection c = getConnection();
            boolean valid = c != null && !c.isClosed() && c.isValid(3);
            if (valid) ensureSchema();
            ready = valid;
            lastError = valid ? "none" : "connection-invalid";
            return new TestResult(valid, mode.name(), TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start), lastError);
        } catch (Exception ex) {
            markFailure(ex);
            return new TestResult(false, mode.name(), TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start), lastError);
        }
    }

    /** Push all current local mirrors to the configured database immediately. */
    public TestResult syncNow() {
        if (mode == Mode.YAML) return new TestResult(true, "YAML", 0L, "nothing-to-sync");
        long start = System.nanoTime();
        try {
            for (Map.Entry<String, File> entry : mirrors.entrySet()) {
                if (!entry.getValue().isFile()) continue;
                writeDocument(entry.getKey(), Files.readString(entry.getValue().toPath(), StandardCharsets.UTF_8));
            }
            return new TestResult(true, mode.name(), TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start), "synced=" + mirrors.size());
        } catch (Exception ex) {
            markFailure(ex);
            return new TestResult(false, mode.name(), TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start), lastError);
        }
    }

    public void reload() {
        flush(3000L);
        closeConnection();
        initialize();
        for (Map.Entry<String, File> e : mirrors.entrySet()) bootstrap(e.getKey(), e.getValue());
    }

    public void flushAndShutdown() {
        flush(5000L);
        writer.shutdown();
        try { writer.awaitTermination(5, TimeUnit.SECONDS); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        closeConnection();
    }

    private void flush(long timeoutMs) {
        if (mode == Mode.YAML || pendingPayloads.isEmpty()) return;
        drainAsync();
        long until = System.currentTimeMillis() + Math.max(250, timeoutMs);
        while ((drainScheduled.get() || !pendingPayloads.isEmpty()) && System.currentTimeMillis() < until) {
            try { Thread.sleep(20L); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
        }
    }

    private void closeConnection() {
        synchronized (connectionLock) {
            if (connection != null) {
                try { connection.close(); } catch (Exception ignored) {}
                connection = null;
            }
        }
    }

    private void markFailure(Throwable ex) {
        ready = false;
        lastError = shortError(ex);
        plugin.getLogger().warning("Storage error: " + lastError);
        closeConnection();
    }

    public Mode mode() { return mode; }
    public boolean isDatabaseMode() { return mode != Mode.YAML; }
    public boolean isReady() { return ready; }
    public String instanceId() { return instanceId; }
    public String lastError() { return lastError; }
    public int queuedWrites() { return pendingPayloads.size(); }
    public long lastSuccessfulWrite() { return lastSuccessfulWrite; }
    public long lastSuccessfulRead() { return lastSuccessfulRead; }

    public String statusLine() {
        return "mode=" + mode + ", ready=" + ready + ", instance=" + instanceId
                + ", queued=" + queuedWrites() + ", lastError=" + lastError;
    }

    private int clamp(int v, int min, int max) { return Math.max(min, Math.min(max, v)); }
    private String sanitizeId(String value) {
        String v = value == null ? "default" : value.trim();
        v = v.replaceAll("[^A-Za-z0-9_.-]", "_");
        return v.isEmpty() ? "default" : (v.length() > 64 ? v.substring(0, 64) : v);
    }
    private String sanitizeTable(String value) {
        String v = value == null ? "plf_documents" : value.replaceAll("[^A-Za-z0-9_]", "");
        if (v.isEmpty()) v = "plf_documents";
        return v.length() > 48 ? v.substring(0, 48) : v;
    }
    private String shortError(Throwable ex) {
        Throwable root = ex;
        while (root.getCause() != null && root.getCause() != root) root = root.getCause();
        String m = root.getMessage();
        if (m == null || m.isBlank()) m = root.getClass().getSimpleName();
        m = m.replace('\n', ' ').replace('\r', ' ');
        return m.length() > 180 ? m.substring(0, 180) : m;
    }

    public record TestResult(boolean success, String mode, long latencyMs, String message) {}
}
