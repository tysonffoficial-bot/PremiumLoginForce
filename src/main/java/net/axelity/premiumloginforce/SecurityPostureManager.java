package net.axelity.premiumloginforce;

import org.bukkit.configuration.file.YamlConfiguration;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Evaluates the effective security posture without pretending that a plugin can
 * make the whole host "unhackable". The score is explainable and every failed
 * check has an actionable remediation.
 */
public final class SecurityPostureManager {
    private final PremiumLoginForce plugin;
    private final CryptoUtil crypto;
    private final StorageManager storage;
    private final BackupManager backups;
    private final WebPanelManager web;

    public SecurityPostureManager(PremiumLoginForce plugin, CryptoUtil crypto, StorageManager storage,
                                  BackupManager backups, WebPanelManager web) {
        this.plugin = plugin;
        this.crypto = crypto;
        this.storage = storage;
        this.backups = backups;
        this.web = web;
    }

    public Report evaluate() {
        List<Check> checks = new ArrayList<>();
        add(checks, "vault", crypto != null && crypto.keyHealthy(), 10,
                "Crypto Vault / master.key", "Regenera master.key solo si aceptas perder secretos cifrados; restaura desde backup si esta corrupta.");
        add(checks, "fail-closed", plugin.getConfig().getBoolean("security.op-protection.fail-closed", true), 10,
                "Fail-closed", "Activa security.op-protection.fail-closed.");
        add(checks, "registered", plugin.getConfig().getBoolean("security.op-protection.require-registered-account", true), 7,
                "Cuenta privilegiada registrada", "Activa require-registered-account para OP/staff protegidos.");
        add(checks, "totp", plugin.getConfig().getBoolean("security.op-protection.require-totp", true), 9,
                "TOTP / Google Authenticator", "Activa security.op-protection.require-totp.");
        add(checks, "new-ip", plugin.getConfig().getBoolean("security.op-protection.ip-authentication.only-new-ip-requires-2fa", true), 5,
                "Challenge de IP nueva", "Activa only-new-ip-requires-2fa.");
        boolean criticalEverySession = plugin.getConfig().getBoolean("security-profiles.profiles.critical.require-2fa-every-session", true);
        add(checks, "critical-session-2fa", criticalEverySession, 8,
                "2FA por sesion para cuentas criticas", "Activa security-profiles.profiles.critical.require-2fa-every-session.");
        boolean enrollmentPrivate = !plugin.getConfig().getBoolean("security.op-protection.enrollment-output.show-to-command-sender", false)
                && !plugin.getConfig().getBoolean("security.op-protection.enrollment-output.show-recovery-codes-to-command-sender", false);
        add(checks, "secret-delivery", enrollmentPrivate, 5,
                "Entrega privada de secretos 2FA", "No muestres secrets/recovery codes al command sender; entrégalos solo al jugador objetivo.");

        int ttl = plugin.getConfig().getInt("security.op-protection.ip-authentication.trusted-ip-expiry-days", 90);
        add(checks, "ip-expiry", ttl > 0 && ttl <= 180, 5,
                "Expiracion de IP confiable", "Usa trusted-ip-expiry-days entre 30 y 180 (90 recomendado).");

        int attempts = plugin.getConfig().getInt("security.op-protection.max-2fa-attempts", 5);
        add(checks, "rate-limit", attempts >= 3 && attempts <= 5, 5,
                "Anti brute-force 2FA", "Mantén max-2fa-attempts entre 3 y 5.");
        add(checks, "audit", plugin.getConfig().getBoolean("audit.enabled", true), 7,
                "Audit log HMAC", "Activa audit.enabled.");
        add(checks, "audit-privacy", !plugin.getConfig().getBoolean("audit.include-full-ip", false), 3,
                "Privacidad de auditoria", "Deja audit.include-full-ip=false salvo necesidad operacional.");
        add(checks, "backup", backups != null && backups.keyHealthy(), 6,
                "Encrypted Backup Vault", "Comprueba backup-recovery.key y ejecuta /plf backup create.");
        add(checks, "backup-auto", plugin.getConfig().getBoolean("backups.auto.enabled", true), 4,
                "Backups automaticos", "Activa backups.auto.enabled.");

        boolean storageHealthy = storage != null && storage.isReady();
        add(checks, "storage", storageHealthy, 5,
                "Storage engine", "Ejecuta /plf storage test y corrige la conexion.");
        if (storage != null && (storage.mode() == StorageManager.Mode.MYSQL || storage.mode() == StorageManager.Mode.MARIADB)) {
            String root = storage.mode() == StorageManager.Mode.MARIADB ? "storage.mariadb" : "storage.mysql";
            boolean ssl = plugin.getConfig().getBoolean(root + ".ssl", true);
            boolean verify = plugin.getConfig().getBoolean(root + ".verify-server-certificate", true);
            add(checks, "db-tls", ssl && verify, 5,
                    "TLS de database", "Activa ssl y verify-server-certificate en la database remota.");
            String pass = plugin.getConfig().getString(root + ".password", "");
            String encPass = plugin.getConfig().getString(root + ".password-encrypted", "");
            boolean secureCredential = encPass != null && !encPass.isBlank();
            boolean placeholderPlain = pass == null || pass.isBlank() || pass.equals("CAMBIA_ESTA_PASSWORD") || pass.equalsIgnoreCase("change-me");
            add(checks, "db-password", secureCredential || !placeholderPlain, 4,
                    "Credencial database cifrada", "Configura una password SQL real; V8 la migrará a password-encrypted con AES-256-GCM.");
            add(checks, "db-password-plaintext", placeholderPlain, 3,
                    "Sin password SQL en texto plano", "Recarga V8 para migrar la password SQL a AES-256-GCM y vaciar el campo plaintext.");
        }

        YamlConfiguration webCfg = YamlConfiguration.loadConfiguration(new File(plugin.getDataFolder(), "web.yml"));
        boolean webEnabled = webCfg.getBoolean("web.enabled", false);
        if (!webEnabled) {
            add(checks, "web-safe", true, 5, "Web Security Console", "Desactivado: superficie remota minima.");
        } else {
            String bind = webCfg.getString("web.bind", "127.0.0.1");
            boolean loopback = isLoopback(bind);
            boolean https = webCfg.getBoolean("web.https.enabled", true);
            boolean remote = webCfg.getBoolean("web.allow-remote", false);
            boolean actions = webCfg.getBoolean("web.actions.enabled", false);
            add(checks, "web-tls", https, 3, "HTTPS del panel", "Activa web.https.enabled.");
            add(checks, "web-bind", loopback || (remote && https), 2, "Exposicion del panel", "Prefiere bind 127.0.0.1 + VPN/reverse proxy.");
            add(checks, "web-actions", !actions, 2, "Panel read-only", "Deja web.actions.enabled=false salvo mantenimiento puntual.");
        }

        YamlConfiguration notify = YamlConfiguration.loadConfiguration(new File(plugin.getDataFolder(), "notifications.yml"));
        boolean webhookEnabled = notify.getBoolean("webhook.enabled", false);
        String webhookUrl = notify.getString("webhook.url", "");
        String webhookEncrypted = notify.getString("webhook.url-encrypted", "");
        boolean webhookTls = !webhookEnabled
                || (webhookEncrypted != null && !webhookEncrypted.isBlank())
                || (webhookUrl != null && webhookUrl.toLowerCase(Locale.ROOT).startsWith("https://"));
        add(checks, "webhook", webhookTls, 3,
                "Webhook TLS", "Si habilitas webhook usa exclusivamente HTTPS.");

        // V6 hardening checks. Optional network services are not penalized when disabled.
        SecurityProfileManager profiles = plugin.getSecurityProfiles();
        boolean profilesEnabled = plugin.getConfig().getBoolean("security-profiles.enabled", true);
        boolean profileHealthy = !profilesEnabled || (profiles != null && profiles.luckPermsReady());
        add(checks, "security-profiles", profileHealthy, 5,
                "LuckPerms Security Profiles", "Instala/activa LuckPerms o desactiva security-profiles si no usaras perfiles por grupo.");
        boolean adminGuard = plugin.getConfig().getBoolean("security-administration.group-protection.enabled", true)
                && plugin.getConfig().getBoolean("security-administration.group-protection.deny-same-or-higher-weight", true)
                && plugin.getConfig().getBoolean("security-administration.group-protection.fail-closed-if-provider-unavailable", true);
        add(checks, "admin-hierarchy", adminGuard, 7,
                "Security Admin Hierarchy Guard", "Activa jerarquia fail-closed para impedir reset 2FA/IP/sesiones de rangos superiores.");

        TrustedDeviceManager devices = plugin.getTrustedDevices();
        boolean deviceEnabled = plugin.getConfig().getBoolean("trusted-device.enabled", true);
        add(checks, "device-signal", !deviceEnabled || (devices != null && devices.enabled()), 3,
                "Trusted Device risk signal", "Activa trusted-device para mejorar el Risk Engine; no sustituye password ni TOTP.");

        boolean sessionsEnabled = plugin.getConfig().getBoolean("sessions.enabled", true);
        add(checks, "sessions", !sessionsEnabled || plugin.getSessionManager() != null, 4,
                "Revocable Session Manager", "Activa sessions.enabled y revisa que el Session Manager cargue correctamente.");

        boolean approvalEnabled = plugin.getConfig().getBoolean("emergency-approval.enabled", true);
        add(checks, "approval", !approvalEnabled || plugin.getApprovalManager() != null, 3,
                "Emergency Approval System", "Activa emergency-approval para cuentas criticas que requieran aprobacion adicional.");

        NetworkSyncManager network = plugin.getNetworkSync();
        boolean networkConfigured = plugin.getConfig().getBoolean("network-sync.enabled", false);
        boolean networkHealthy = !networkConfigured || (network != null && network.enabled() && !network.status().toUpperCase(Locale.ROOT).contains("MISCONFIGURED"));
        add(checks, "network-sync", networkHealthy, 3,
                "Velocity / Redis Network Sync", "Si habilitas Redis usa un shared-secret aleatorio de al menos 32 caracteres y revisa /plf network status.");
        if (networkConfigured) {
            boolean replay = plugin.getConfig().getLong("network-sync.security.max-clock-skew-seconds", 45L) <= 120L
                    && plugin.getConfig().getLong("network-sync.security.replay-cache-seconds", 180L) >= 60L;
            add(checks, "redis-replay", replay, 5,
                    "Redis anti-replay", "Usa timestamp+nonce, max-clock-skew <=120s y replay-cache >=60s.");
        }

        CriticalAlertManager criticalAlerts = plugin.getCriticalAlerts();
        boolean alertFeature = plugin.getConfig().getBoolean("critical-alerts.enabled", true);
        boolean alertChannel = false;
        if (criticalAlerts != null && criticalAlerts.enabled()) {
            String alertStatus = criticalAlerts.status().toLowerCase(Locale.ROOT);
            alertChannel = alertStatus.contains("discord=true") || alertStatus.contains("gmail=true");
        }
        add(checks, "critical-alerts", !alertFeature || alertChannel, 5,
                "Critical Discord/Gmail Alerts", "Configura al menos Discord o Gmail en critical-alerts.yml y ejecuta /plf alerts test <jugador>.");
        File criticalFile = new File(plugin.getDataFolder(), "critical-alerts.yml");
        YamlConfiguration criticalCfg = YamlConfiguration.loadConfiguration(criticalFile);
        boolean gmailEnabled = criticalCfg.getBoolean("critical-alerts.gmail.enabled", false);
        add(checks, "smtp-hostname", !gmailEnabled || criticalCfg.getBoolean("critical-alerts.gmail.verify-hostname", true), 4,
                "SMTP TLS hostname verification", "Deja critical-alerts.gmail.verify-hostname=true.");

        boolean rotationEnabled = plugin.getConfig().getBoolean("key-rotation.enabled", true);
        File rotationState = new File(plugin.getDataFolder(), "key-rotation.yml");
        add(checks, "key-rotation", !rotationEnabled || rotationState.isFile(), 4,
                "Cryptographic Key Rotation", "Activa key-rotation y verifica /plf keys status.");

        File master = new File(plugin.getDataFolder(), "master.key");
        add(checks, "key-permissions", securePermissions(master.toPath()), 3,
                "Permisos master.key", "En Linux aplica chmod 600 a master.key.");

        int total = checks.stream().mapToInt(Check::weight).sum();
        int earned = checks.stream().filter(Check::passed).mapToInt(Check::weight).sum();
        int score = total == 0 ? 0 : (int) Math.round(earned * 100.0 / total);
        String grade = score >= 95 ? "INDUSTRIAL" : score >= 85 ? "HARDENED" : score >= 70 ? "STRONG" : score >= 50 ? "REVIEW" : "CRITICAL";
        long failed = checks.stream().filter(c -> !c.passed()).count();
        return new Report(score, grade, failed, List.copyOf(checks));
    }

    public int hardenSensitiveFiles() {
        int changed = 0;
        for (String name : List.of(
                "master.key", "backup-recovery.key", "web-panel.secret", "web-auth.yml",
                "security.yml", "pending.yml", "critical-alerts.yml", "devices.yml",
                "sessions.yml", "key-rotation.yml", "password-state.yml", "reconnect.yml")) {
            File f = new File(plugin.getDataFolder(), name);
            if (!f.isFile()) continue;
            try {
                Files.setPosixFilePermissions(f.toPath(), EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
                changed++;
            } catch (Exception ignored) {
                // Windows / non-POSIX filesystem. ACLs are managed by the OS/panel.
            }
        }
        return changed;
    }

    private boolean securePermissions(Path path) {
        try {
            if (!Files.isRegularFile(path)) return false;
            Set<PosixFilePermission> p = Files.getPosixFilePermissions(path);
            return !p.contains(PosixFilePermission.GROUP_READ)
                    && !p.contains(PosixFilePermission.GROUP_WRITE)
                    && !p.contains(PosixFilePermission.GROUP_EXECUTE)
                    && !p.contains(PosixFilePermission.OTHERS_READ)
                    && !p.contains(PosixFilePermission.OTHERS_WRITE)
                    && !p.contains(PosixFilePermission.OTHERS_EXECUTE);
        } catch (UnsupportedOperationException ex) {
            return true; // Windows: POSIX check does not apply.
        } catch (Exception ex) {
            return false;
        }
    }

    private boolean isLoopback(String bind) {
        if (bind == null) return true;
        String b = bind.trim().toLowerCase(Locale.ROOT);
        return b.equals("127.0.0.1") || b.equals("localhost") || b.equals("::1") || b.equals("0:0:0:0:0:0:0:1");
    }

    private void add(List<Check> checks, String id, boolean pass, int weight, String label, String remediation) {
        checks.add(new Check(id, pass, weight, label, remediation));
    }

    public record Check(String id, boolean passed, int weight, String label, String remediation) {}
    public record Report(int score, String grade, long failedChecks, List<Check> checks) {}
}
