package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.configuration.file.YamlConfiguration;

import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Security engine for protected accounts (operators and/or permission-based accounts).
 * New IPs require the configured password/TOTP flow. Critical security profiles may also
 * require a fresh password + TOTP on every server session even when the IP is trusted.
 */
public final class OpSecurityManager {
    private final PremiumLoginForce plugin;
    private final LanguageManager lang;
    private final PremiumLoginHook hook;
    private final AuditLogger audit;
    private final CryptoUtil crypto;
    private final SecurityUi ui;
    private final File file;
    private YamlConfiguration data;

    private final Set<UUID> locked = ConcurrentHashMap.newKeySet();
    private final Set<UUID> newIpChallenge = ConcurrentHashMap.newKeySet();
    private final Set<UUID> sessionTotpChallenge = ConcurrentHashMap.newKeySet();
    private final Set<UUID> passwordVerified = ConcurrentHashMap.newKeySet();
    private final Map<UUID, String> sessionIpFingerprint = new ConcurrentHashMap<>();
    private final Map<String, AttemptState> ipAttempts = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();

    public OpSecurityManager(PremiumLoginForce plugin, LanguageManager lang, PremiumLoginHook hook,
                             AuditLogger audit, CryptoUtil crypto) {
        this.plugin = plugin;
        this.lang = lang;
        this.hook = hook;
        this.audit = audit;
        this.crypto = crypto;
        this.ui = new SecurityUi(plugin, lang);
        this.file = new File(plugin.getDataFolder(), "security.yml");
        plugin.getStorageManager().bootstrap("security", file);
        load();
    }

    public void load() { data = YamlConfiguration.loadConfiguration(file); }
    public void save() {
        try {
            data.save(file);
            plugin.getStorageManager().queueMirrorSave("security", file);
        } catch (IOException e) { plugin.getLogger().severe("No se pudo guardar security.yml: " + e.getMessage()); }
    }

    public boolean enabled() { return plugin.getConfig().getBoolean("security.op-protection.enabled", true); }
    public boolean shouldProtect(Player player) {
        if (!enabled()) return false;
        boolean ops = plugin.getConfig().getBoolean("security.op-protection.protect-operators", true);
        String perm = plugin.getConfig().getString("security.op-protection.protect-permission", "premiumloginforce.protected");
        boolean base = (ops && player.isOp()) || (perm != null && !perm.isBlank() && player.hasPermission(perm));
        SecurityProfileManager profiles = plugin.getSecurityProfiles();
        return base || (profiles != null && profiles.resolve(player).protectedAccount());
    }

    public void scheduleChallenge(Player player) {
        if (!shouldProtect(player)) { clearSession(player); return; }
        UUID uuid = player.getUniqueId();
        if (!hook.isReady() && !hook.hook()) {
            failClosed(player, "hook-unavailable");
            return;
        }

        Boolean registered = hook.isRegistered(player);
        if (plugin.getConfig().getBoolean("security.op-protection.require-registered-account", true)
                && !Boolean.TRUE.equals(registered)) {
            locked.add(uuid);
            hook.forceLogout(player);
            audit.log("PROTECTED_UNREGISTERED", "SYSTEM", player.getName(), "blocked=true");
            Bukkit.getScheduler().runTaskLater(plugin, () -> {
                if (player.isOnline()) player.kickPlayer(lang.color(lang.raw("security.protected-unregistered-kick")));
            }, 2L);
            return;
        }

        String ip = currentIp(player);
        if (ip == null) { failClosed(player, "ip-unavailable"); return; }
        migratePlainTrustedIps(uuid, player.getName());

        Boolean premiumRecognized = hook.isCurrentIpRecognized(player);
        boolean remembered = isTrustedIp(uuid, ip);
        if (Boolean.TRUE.equals(premiumRecognized) || remembered) {
            if (Boolean.TRUE.equals(premiumRecognized)
                    && plugin.getConfig().getBoolean("security.op-protection.ip-authentication.import-premiumlogin-ip", true)) {
                addTrustedIp(uuid, player.getName(), ip);
            }
            newIpChallenge.remove(uuid);
            SecurityProfileManager profiles = plugin.getSecurityProfiles();
            SecurityProfileManager.Profile profile = profiles == null ? null : profiles.resolve(player);
            boolean everySession = profile != null && profile.require2faEverySession() && requiresTotp(player);
            if (everySession) {
                sessionTotpChallenge.add(uuid);
                locked.add(uuid);
                passwordVerified.remove(uuid);
                sessionIpFingerprint.remove(uuid);
                hook.forceLogout(player); // fail closed: bridge/plugins cannot see a critical session as authenticated before TOTP.
                long delay = Math.max(1L, plugin.getConfig().getLong("security.op-protection.join-check-delay-ticks", 40L));
                Bukkit.getScheduler().runTaskLater(plugin, () -> {
                    if (player.isOnline() && sessionTotpChallenge.contains(uuid)) beginSessionChallenge(player);
                }, delay);
            } else {
                sessionTotpChallenge.remove(uuid);
                passwordVerified.remove(uuid);
                unlock(player, ip);
            }
            TrustedDeviceManager devices = plugin.getTrustedDevices();
            if (devices != null && devices.enabled() && !devices.isTrusted(player)
                    && plugin.getConfig().getBoolean("trusted-device.alert-on-new-device-signal", true)) {
                audit.log("NEW_DEVICE_SIGNAL", "SYSTEM", player.getName(), "device=" + devices.shortId(player));
                plugin.getCriticalAlerts().newDevice(player);
            }
            audit.log(everySession ? "KNOWN_IP_SESSION_2FA" : "KNOWN_IP",
                    Boolean.TRUE.equals(premiumRecognized) ? "PremiumLogin" : "PremiumLoginForce",
                    player.getName(), "ip=" + auditIp(ip) + " everySession=" + everySession);
            return;
        }

        if (isLockdown()) {
            locked.add(uuid);
            hook.forceLogout(player);
            audit.log("LOCKDOWN_NEW_IP_DENY", "SYSTEM", player.getName(), "ip=" + auditIp(ip));
            alert("alerts.lockdown-deny", "%player%", player.getName(), "%ip%", maskIp(ip));
            Bukkit.getScheduler().runTaskLater(plugin, () -> {
                if (player.isOnline()) player.kickPlayer(lang.color(lang.raw("security.lockdown-kick")));
            }, 2L);
            return;
        }

        newIpChallenge.add(uuid);
        sessionTotpChallenge.remove(uuid);
        locked.add(uuid);
        passwordVerified.remove(uuid);
        sessionIpFingerprint.remove(uuid);
        hook.forceLogout(player); // critical: never let PremiumLogin/bridge treat a new-IP account as authenticated early.

        long delay = Math.max(1L, plugin.getConfig().getLong("security.op-protection.join-check-delay-ticks", 40L));
        Bukkit.getScheduler().runTaskLater(plugin, () -> {
            if (player.isOnline() && newIpChallenge.contains(uuid)) beginChallenge(player);
        }, delay);
    }

    public void beginChallenge(Player player) {
        if (!shouldProtect(player) || !newIpChallenge.contains(player.getUniqueId())) return;
        String ip = currentIp(player);
        locked.add(player.getUniqueId());
        hook.forceLogout(player);
        lang.send(player, "security.new-ip-detected", "%ip%", maskIp(ip));
        ui.newIp(player, maskIp(ip));
        alert("alerts.new-ip", "%player%", player.getName(), "%ip%", maskIp(ip));
        if (plugin.getCriticalAlerts() != null) plugin.getCriticalAlerts().newIp(player);

        if (requiresTotp(player) && !hasTotp(player.getUniqueId()) && !hasPendingEnrollment(player.getUniqueId())) {
            lang.send(player, "security.2fa-not-enrolled");
            if (plugin.selfEnrollmentAllowed(player)) lang.send(player, "security.self-enrollment-hint");
            else lang.send(player, "security.contact-console");
            audit.log("NEW_IP_LOCK_NO_2FA", "SYSTEM", player.getName(), "ip=" + auditIp(ip));
            return;
        }
        if (requiresPasswordFirst() && !passwordVerified.contains(player.getUniqueId())) {
            lang.send(player, "security.new-ip-login-first");
        } else {
            lang.sendList(player, "security.new-ip-challenge-lines", "%ip%", maskIp(ip));
        }
        audit.log("NEW_IP_CHALLENGE", "SYSTEM", player.getName(), "ip=" + auditIp(ip));
    }

    public void beginSessionChallenge(Player player) {
        UUID uuid = player.getUniqueId();
        if (!shouldProtect(player) || !sessionTotpChallenge.contains(uuid)) return;
        locked.add(uuid);
        hook.forceLogout(player);
        if (requiresTotp(player) && !hasTotp(uuid) && !hasPendingEnrollment(uuid)) {
            lang.send(player, "security.2fa-not-enrolled");
            if (plugin.selfEnrollmentAllowed(player)) lang.send(player, "security.self-enrollment-hint");
            else lang.send(player, "security.contact-console");
            audit.log("SESSION_2FA_NO_ENROLLMENT", "SYSTEM", player.getName(), "blocked=true");
            return;
        }
        if (requiresPasswordForCurrentChallenge(player) && !passwordVerified.contains(uuid)) {
            lang.send(player, "security.session-login-first");
        } else {
            lang.sendList(player, "security.session-2fa-lines");
        }
        audit.log("SESSION_2FA_CHALLENGE", "SYSTEM", player.getName(), "profile=" + profileName(player));
    }

    /** Periodic fail-closed/session-binding guard. */
    public void guard(Player player) {
        if (!shouldProtect(player)) { clearSession(player); return; }
        if (!hook.isReady() && !hook.hook()) { failClosed(player, "hook-lost"); return; }

        UUID uuid = player.getUniqueId();
        if (newIpChallenge.contains(uuid) || sessionTotpChallenge.contains(uuid)) {
            locked.add(uuid);
            if (Boolean.TRUE.equals(hook.isLoggedIn(player))) hook.forceLogout(player);
            return;
        }

        String current = currentIp(player);
        if (current == null) { failClosed(player, "ip-lost"); return; }
        String currentFp = fingerprintIp(current);
        String bound = sessionIpFingerprint.get(uuid);
        if (bound == null) {
            scheduleChallenge(player); // covers OP/permission escalation after join.
            return;
        }
        if (!crypto.constantTimeEquals(bound, currentFp)) {
            locked.add(uuid);
            newIpChallenge.add(uuid);
            passwordVerified.remove(uuid);
            sessionIpFingerprint.remove(uuid);
            hook.forceLogout(player);
            audit.log("SESSION_IP_CHANGED", "SYSTEM", player.getName(), "ip=" + auditIp(current));
            alert("alerts.session-ip-changed", "%player%", player.getName());
            beginChallenge(player);
        }
    }

    private void failClosed(Player player, String reason) {
        if (!plugin.getConfig().getBoolean("security.op-protection.fail-closed", true)) return;
        locked.add(player.getUniqueId());
        hook.forceLogout(player);
        audit.log("FAIL_CLOSED", "SYSTEM", player.getName(), "reason=" + reason);
        Bukkit.getScheduler().runTaskLater(plugin, () -> {
            if (player.isOnline()) player.kickPlayer(lang.color(lang.raw("security.fail-closed-kick")));
        }, 2L);
    }

    public boolean requiresNewIpChallenge(Player player) {
        return shouldProtect(player) && newIpChallenge.contains(player.getUniqueId());
    }

    public boolean requiresSessionTotpChallenge(Player player) {
        return shouldProtect(player) && sessionTotpChallenge.contains(player.getUniqueId());
    }

    public boolean requiresCredentialChallenge(Player player) {
        return requiresNewIpChallenge(player) || requiresSessionTotpChallenge(player);
    }

    public boolean requiresPasswordForCurrentChallenge(Player player) {
        if (requiresNewIpChallenge(player)) return requiresPasswordFirst();
        SecurityProfileManager profiles = plugin.getSecurityProfiles();
        return requiresSessionTotpChallenge(player) && profiles != null && profiles.resolve(player).requirePasswordEverySession();
    }

    /** True when the current PLF credential challenge has already passed its password step. */
    public boolean isPasswordStepSatisfied(Player player) {
        return player != null && passwordVerified.contains(player.getUniqueId());
    }

    public PremiumLoginHook.PasswordResult validatePasswordForChallenge(Player player, String password) {
        if (!requiresCredentialChallenge(player)) return PremiumLoginHook.PasswordResult.ERROR;
        return hook.verifyPasswordOnly(player, password);
    }

    public void passwordAcceptedForChallenge(Player player) {
        if (!requiresCredentialChallenge(player)) return;
        passwordVerified.add(player.getUniqueId());
        hook.forceLogout(player);
        if (requiresNewIpChallenge(player)) {
            lang.send(player, "security.password-accepted-new-ip");
            if (requiresTotp(player) && !hasTotp(player.getUniqueId()) && !hasPendingEnrollment(player.getUniqueId())
                    && plugin.selfEnrollmentAllowed(player)) lang.send(player, "security.self-enrollment-hint");
            else lang.sendList(player, "security.new-ip-challenge-lines", "%ip%", maskIp(currentIp(player)));
        } else {
            lang.send(player, "security.password-accepted-session");
            if (requiresTotp(player) && !hasTotp(player.getUniqueId()) && !hasPendingEnrollment(player.getUniqueId())
                    && plugin.selfEnrollmentAllowed(player)) lang.send(player, "security.self-enrollment-hint");
            else lang.sendList(player, "security.session-2fa-lines");
        }
        ui.passwordAccepted(player);
        audit.log("PASSWORD_STEP_OK", player.getName(), player.getName(), "challenge=" + challengeType(player) + " ip=" + auditIp(currentIp(player)));
    }

    /** Administrative bypass only skips the password step; every required 2FA still remains mandatory. */
    public void approvePasswordStep(Player player, String actor) {
        if (!requiresCredentialChallenge(player)) return;
        passwordVerified.add(player.getUniqueId());
        hook.forceLogout(player);
        lang.send(player, "admin-login.op-security-remains");
        if (requiresNewIpChallenge(player)) lang.sendList(player, "security.new-ip-challenge-lines", "%ip%", maskIp(currentIp(player)));
        else lang.sendList(player, "security.session-2fa-lines");
        audit.log("ADMIN_PASSWORD_STEP_BYPASS", actor, player.getName(), "challenge=" + challengeType(player) + " 2fa-still-required=true");
        alert("alerts.admin-bypass", "%actor%", actor, "%player%", player.getName());
    }

    public VerifyResult verify(Player player, String code) {
        if (!shouldProtect(player)) return VerifyResult.NOT_REQUIRED;
        UUID uuid = player.getUniqueId();
        String ip = currentIp(player);
        boolean newIp = newIpChallenge.contains(uuid);
        boolean sessionChallenge = sessionTotpChallenge.contains(uuid);
        boolean challenge = newIp || sessionChallenge;
        boolean pendingEnroll = hasPendingEnrollment(uuid);

        if (!challenge && !pendingEnroll) {
            lang.send(player, "security.not-required");
            return VerifyResult.NOT_REQUIRED;
        }
        if (challenge && requiresPasswordForCurrentChallenge(player) && !passwordVerified.contains(uuid)) {
            lang.send(player, "security.login-first");
            return VerifyResult.LOGIN_FIRST;
        }

        long remaining = rateLimitRemaining(uuid, fingerprintIp(ip));
        if (remaining > 0) {
            lang.send(player, "security.2fa-locked", "%seconds%", Long.toString(remaining));
            ui.denied(player);
            return VerifyResult.RATE_LIMITED;
        }

        boolean enrollmentConfirmation = false;
        String secret;
        if (pendingEnroll) {
            long expires = data.getLong(path(uuid, "pending-totp-expires"));
            if (expires > 0 && System.currentTimeMillis() > expires) {
                clearPendingEnrollment(uuid);
                lang.send(player, "security.enrollment-expired");
                return VerifyResult.ENROLLMENT_EXPIRED;
            }
            secret = crypto.decrypt(data.getString(path(uuid, "pending-totp-secret")));
            enrollmentConfirmation = true;
        } else {
            secret = getSecret(uuid);
        }

        if (requiresTotp(player) && (secret == null || secret.isBlank())) {
            lang.send(player, "security.2fa-not-enrolled");
            return VerifyResult.NOT_ENROLLED;
        }

        long step = TotpUtil.verifyStep(secret, code,
                Math.max(0, plugin.getConfig().getInt("security.op-protection.totp-window", 1)));
        boolean backup = false;
        boolean valid = step != Long.MIN_VALUE;

        if (valid && !enrollmentConfirmation) {
            long last = data.getLong(path(uuid, "last-totp-step"));
            if (last > 0 && step <= last) {
                lang.send(player, "security.2fa-replay");
                recordFailure(uuid, fingerprintIp(ip));
                audit.log("TOTP_REPLAY", player.getName(), player.getName(), "ip=" + auditIp(ip));
                ui.denied(player);
                return VerifyResult.REPLAYED;
            }
        }

        if (!valid && !enrollmentConfirmation
                && plugin.getConfig().getBoolean("security.op-protection.backup-codes.enabled", true)) {
            valid = consumeBackupCode(uuid, code);
            backup = valid;
        }

        if (!valid) {
            long lock = recordFailure(uuid, fingerprintIp(ip));
            lang.send(player, "security.2fa-invalid");
            if (lock > 0) {
                lang.send(player, "security.2fa-lockout-triggered", "%seconds%", Long.toString(lock));
                alert("alerts.lockout", "%player%", player.getName(), "%seconds%", Long.toString(lock));
            }
            audit.log("2FA_FAILURE", player.getName(), player.getName(), "ip=" + auditIp(ip));
            ui.denied(player);
            return VerifyResult.INVALID;
        }

        resetRate(uuid, fingerprintIp(ip));
        List<String> newBackupCodes = Collections.emptyList();
        if (enrollmentConfirmation) {
            String encryptedPending = data.getString(path(uuid, "pending-totp-secret"));
            data.set(path(uuid, "totp-secret"), encryptedPending);
            data.set(path(uuid, "pending-totp-secret"), null);
            data.set(path(uuid, "pending-totp-expires"), null);
            data.set(path(uuid, "last-totp-step"), step);
            newBackupCodes = generateBackupCodes(uuid, player.getName());
            save();
            lang.send(player, "security.enrollment-confirmed");
            lang.sendList(player, "security.backup-codes-lines", "%backup_codes%", String.join(" ", newBackupCodes));
            audit.log("2FA_ENROLL_CONFIRMED", player.getName(), player.getName(), "confirmed=true");
        } else if (!backup && step != Long.MIN_VALUE) {
            data.set(path(uuid, "last-totp-step"), step);
            save();
        }

        if (challenge) {
            if (newIp) {
                if (!finishNewIp(player, ip)) {
                    lang.send(player, "security.ip-register-failed");
                    audit.log("2FA_IP_SAVE_FAILURE", player.getName(), player.getName(), "ip=" + auditIp(ip));
                    return VerifyResult.SAVE_FAILED;
                }
                if (plugin.getApprovalManager() != null && plugin.getApprovalManager().get(uuid) != null) {
                    audit.log(backup ? "BACKUP_CODE_APPROVAL_PENDING" : "2FA_APPROVAL_PENDING", player.getName(), player.getName(), "ip=" + auditIp(ip));
                    ui.passwordAccepted(player);
                    return VerifyResult.APPROVAL_PENDING;
                }
                lang.send(player, "security.2fa-success", "%ip%", maskIp(ip));
                audit.log(backup ? "BACKUP_CODE_SUCCESS" : "2FA_SUCCESS", player.getName(), player.getName(), "ip=" + auditIp(ip));
            } else if (sessionChallenge) {
                if (!completeKnownIpSessionLogin(player, ip, backup ? "RECOVERY" : "TOTP")) {
                    lang.send(player, "security.session-login-failed");
                    audit.log("SESSION_2FA_LOGIN_FAILURE", player.getName(), player.getName(), "ip=" + auditIp(ip));
                    return VerifyResult.SAVE_FAILED;
                }
                lang.send(player, "security.session-2fa-success");
                audit.log(backup ? "SESSION_BACKUP_CODE_SUCCESS" : "SESSION_2FA_SUCCESS", player.getName(), player.getName(), "ip=" + auditIp(ip));
            }
        }
        ui.success(player);
        return enrollmentConfirmation ? VerifyResult.ENROLLMENT_CONFIRMED : VerifyResult.SUCCESS;
    }

    private boolean finishNewIp(Player player, String ip) {
        if (ip == null) return false;
        ApprovalManager approvals = plugin.getApprovalManager();
        if (approvals != null && approvals.requiresApproval(player)) {
            ApprovalManager.Request request = approvals.request(player, ip);
            hook.forceLogout(player);
            locked.add(player.getUniqueId());
            lang.send(player, "security.blocked");
            player.sendMessage(lang.color(lang.prefix() + "&e2FA correcto. &7Esta cuenta requiere aprobación administrativa. &8ID: &b" + request.id));
            audit.log("2FA_OK_APPROVAL_PENDING", player.getName(), player.getName(), "request=" + request.id + " ip=" + auditIp(ip));
            return true;
        }
        return completeNewIpLogin(player, ip, "2FA");
    }

    private boolean completeNewIpLogin(Player player, String ip, String actor) {
        if (ip == null) return false;
        if (!hook.forceLogin(player)) return false;
        if (!hook.registerCurrentIp(player)) { hook.forceLogout(player); return false; }
        if (plugin.getConfig().getBoolean("security.op-protection.ip-authentication.remember-verified-ips", true)) addTrustedIp(player.getUniqueId(), player.getName(), ip);
        newIpChallenge.remove(player.getUniqueId()); sessionTotpChallenge.remove(player.getUniqueId()); passwordVerified.remove(player.getUniqueId()); unlock(player, ip);
        lang.send(player, "security.ip-registered", "%ip%", maskIp(ip));
        if (plugin.getTrustedDevices() != null && plugin.getConfig().getBoolean("trusted-device.auto-trust-after-2fa", true))
            plugin.getTrustedDevices().trustCurrent(player, actor, "Verified-" + plugin.getTrustedDevices().shortId(player));
        return true;
    }

    private boolean completeKnownIpSessionLogin(Player player, String ip, String method) {
        if (ip == null) return false;
        if (!hook.forceLogin(player)) return false;
        sessionTotpChallenge.remove(player.getUniqueId());
        passwordVerified.remove(player.getUniqueId());
        unlock(player, ip);
        audit.log("CRITICAL_SESSION_OPENED", player.getName(), player.getName(), "method=" + method + " profile=" + profileName(player));
        return true;
    }

    public boolean completeApprovedNewIp(Player player, String actor, String requestId) {
        if (!requiresNewIpChallenge(player)) return false;
        boolean ok = completeNewIpLogin(player, currentIp(player), "APPROVAL:" + actor);
        if (ok) { lang.send(player, "security.2fa-success", "%ip%", maskIp(currentIp(player))); audit.log("APPROVED_NEW_IP_LOGIN", actor, player.getName(), "request=" + requestId); }
        return ok;
    }

    private void unlock(Player player, String ip) {
        locked.remove(player.getUniqueId());
        if (ip != null) sessionIpFingerprint.put(player.getUniqueId(), fingerprintIp(ip));
    }

    public void invalidate(Player player) {
        if (!shouldProtect(player)) return;
        passwordVerified.remove(player.getUniqueId());
        // Force-login keeps trusted IP history but critical profiles can require a fresh TOTP for the new session.
        SecurityProfileManager profiles = plugin.getSecurityProfiles();
        boolean everySession = profiles != null && profiles.resolve(player).require2faEverySession() && requiresTotp(player);
        if (everySession) {
            sessionTotpChallenge.add(player.getUniqueId());
            locked.add(player.getUniqueId());
            sessionIpFingerprint.remove(player.getUniqueId());
        } else if (requiresNewIpChallenge(player)) locked.add(player.getUniqueId());
    }

    public void clearSession(Player player) {
        UUID uuid = player.getUniqueId();
        locked.remove(uuid); newIpChallenge.remove(uuid); sessionTotpChallenge.remove(uuid); passwordVerified.remove(uuid); sessionIpFingerprint.remove(uuid);
    }

    public boolean isLocked(Player player) { return locked.contains(player.getUniqueId()); }
    public boolean canUsePrivilegedCommands(Player player) { return !shouldProtect(player) || !isLocked(player); }
    public boolean requiresTotp() { return plugin.getConfig().getBoolean("security.op-protection.require-totp", true); }
    public boolean requiresTotp(Player player) {
        // Optional UUID-based 2FA bypass: NEVER skips password or IP challenge.
        if (plugin.is2faBypassed(player.getUniqueId())) return false;
        boolean baseProtected = player.isOp();
        String perm = plugin.getConfig().getString("security.op-protection.protect-permission", "premiumloginforce.protected");
        if (perm != null && !perm.isBlank() && player.hasPermission(perm)) baseProtected = true;
        boolean baseRequirement = baseProtected && requiresTotp();
        SecurityProfileManager profiles = plugin.getSecurityProfiles();
        boolean profileRequirement = profiles != null && plugin.getConfig().getBoolean("security-profiles.enabled", true)
                && profiles.resolve(player).require2fa();
        return baseRequirement || profileRequirement;
    }
    public boolean requiresPasswordFirst() { return plugin.getConfig().getBoolean("security.op-protection.require-premiumlogin-first", true); }

    private String challengeType(Player player) {
        if (requiresNewIpChallenge(player)) return "NEW_IP";
        if (requiresSessionTotpChallenge(player)) return "SESSION_2FA";
        return "NONE";
    }

    private String profileName(Player player) {
        SecurityProfileManager profiles = plugin.getSecurityProfiles();
        return profiles == null ? "default" : profiles.resolve(player).name();
    }

    public String currentIp(Player player) {
        InetSocketAddress address = player.getAddress();
        if (address == null) return null;
        InetAddress inet = address.getAddress();
        String raw = inet != null ? inet.getHostAddress() : address.getHostString();
        return normalizeIp(raw);
    }

    private String normalizeIp(String ip) {
        if (ip == null) return null;
        String value = ip.trim().toLowerCase(Locale.ROOT);
        if (value.startsWith("::ffff:") && value.substring(7).contains(".")) value = value.substring(7);
        int zone = value.indexOf('%');
        if (zone > 0) value = value.substring(0, zone);
        return value;
    }

    public String maskIp(String ip) {
        if (ip == null || ip.isBlank()) return "unknown";
        if (!plugin.getConfig().getBoolean("privacy.mask-ip-in-messages", true)) return ip;
        if (ip.contains(".")) {
            String[] p = ip.split("\\.");
            return p.length == 4 ? p[0] + "." + p[1] + "." + p[2] + ".*" : "***";
        }
        String[] p = ip.split(":");
        StringBuilder out = new StringBuilder();
        int shown = 0;
        for (String part : p) {
            if (part.isEmpty()) continue;
            if (shown++ >= 3) break;
            if (!out.isEmpty()) out.append(':');
            out.append(part);
        }
        return out + "::*";
    }

    private String auditIp(String ip) {
        return plugin.getConfig().getBoolean("audit.include-full-ip", false) ? String.valueOf(ip) : maskIp(ip);
    }
    private String fingerprintIp(String ip) { return crypto.hmacHex("trusted-ip", normalizeIp(ip)); }

    private void migratePlainTrustedIps(UUID uuid, String name) {
        String oldPath = path(uuid, "trusted-ips");
        List<String> plain = new ArrayList<>(data.getStringList(oldPath));
        if (plain.isEmpty()) return;
        List<String> hashes = new ArrayList<>(data.getStringList(path(uuid, "trusted-ip-hashes")));
        for (String ip : plain) {
            if (ip == null || ip.isBlank()) continue;
            String fp = fingerprintIp(ip);
            if (!hashes.contains(fp)) hashes.add(fp);
        }
        data.set(path(uuid, "name"), name);
        data.set(path(uuid, "trusted-ip-hashes"), hashes);
        data.set(oldPath, null); // remove plaintext IP history from disk.
        save();
        audit.log("IP_HISTORY_MIGRATED", "SYSTEM", name, "count=" + plain.size());
    }

    public boolean isTrustedIp(UUID uuid, String ip) {
        if (ip == null) return false;
        migratePlainTrustedIps(uuid, data.getString(path(uuid, "name"), uuid.toString()));
        String candidate = fingerprintIp(ip);
        List<String> hashes = new ArrayList<>(data.getStringList(path(uuid, "trusted-ip-hashes")));
        for (String stored : hashes) {
            if (!crypto.constantTimeEquals(stored, candidate)) continue;
            long expiresAt = data.getLong(path(uuid, "trusted-ip-meta." + stored + ".expires-at"), 0L);
            if (expiresAt > 0L && System.currentTimeMillis() >= expiresAt) {
                hashes.removeIf(h -> crypto.constantTimeEquals(h, stored));
                data.set(path(uuid, "trusted-ip-hashes"), hashes);
                data.set(path(uuid, "trusted-ip-meta." + stored), null);
                save();
                audit.log("TRUSTED_IP_EXPIRED", "SYSTEM", data.getString(path(uuid, "name"), uuid.toString()), "expired=true");
                return false;
            }
            return true;
        }
        return false;
    }

    public long trustedIpRemainingSeconds(UUID uuid, String ip) {
        if (ip == null) return -1L;
        String candidate = fingerprintIp(ip);
        long expiresAt = data.getLong(path(uuid, "trusted-ip-meta." + candidate + ".expires-at"), 0L);
        if (expiresAt <= 0L) return Long.MAX_VALUE;
        return Math.max(0L, (expiresAt - System.currentTimeMillis()) / 1000L);
    }

    public void addTrustedIp(UUID uuid, String name, String ip) {
        if (ip == null || ip.isBlank()) return;
        migratePlainTrustedIps(uuid, name);
        String candidate = fingerprintIp(ip);
        List<String> hashes = new ArrayList<>(data.getStringList(path(uuid, "trusted-ip-hashes")));
        hashes.removeIf(h -> crypto.constantTimeEquals(h, candidate));
        hashes.add(candidate);
        int max = Math.max(1, plugin.getConfig().getInt("security.op-protection.ip-authentication.max-remembered-ips", 12));
        Player onlineForPolicy = Bukkit.getPlayer(uuid);
        if (onlineForPolicy != null && plugin.getSecurityProfiles() != null) max = Math.max(1, plugin.getSecurityProfiles().resolve(onlineForPolicy).maxTrustedIps());
        while (hashes.size() > max) {
            String removed = hashes.remove(0);
            data.set(path(uuid, "trusted-ip-meta." + removed), null);
        }
        long now = System.currentTimeMillis();
        String meta = path(uuid, "trusted-ip-meta." + candidate);
        if (data.getLong(meta + ".first-seen", 0L) <= 0L) data.set(meta + ".first-seen", now);
        data.set(meta + ".last-approved", now);
        int days = plugin.getConfig().getInt("security.op-protection.ip-authentication.trusted-ip-expiry-days", 90);
        if (onlineForPolicy != null && plugin.getSecurityProfiles() != null) days = plugin.getSecurityProfiles().resolve(onlineForPolicy).trustedIpExpiryDays();
        data.set(meta + ".expires-at", days <= 0 ? 0L : now + days * 86_400_000L);
        data.set(path(uuid, "name"), name);
        data.set(path(uuid, "trusted-ip-hashes"), hashes);
        save();
    }

    public boolean removeTrustedIp(UUID uuid, String ipOrAll) {
        migratePlainTrustedIps(uuid, data.getString(path(uuid, "name"), uuid.toString()));
        String key = path(uuid, "trusted-ip-hashes");
        List<String> hashes = new ArrayList<>(data.getStringList(key));
        if (ipOrAll.equalsIgnoreCase("all")) {
            boolean had = !hashes.isEmpty();
            data.set(key, new ArrayList<String>());
            data.set(path(uuid, "trusted-ip-meta"), null);
            save(); return had;
        }
        String candidate = fingerprintIp(ipOrAll);
        boolean removed = hashes.removeIf(h -> crypto.constantTimeEquals(h, candidate));
        if (removed) { data.set(key, hashes); data.set(path(uuid, "trusted-ip-meta." + candidate), null); save(); }
        return removed;
    }

    public int getTrustedIpCount(UUID uuid) {
        migratePlainTrustedIps(uuid, data.getString(path(uuid, "name"), uuid.toString()));
        return data.getStringList(path(uuid, "trusted-ip-hashes")).size();
    }

    public void approveCurrentTrustedIp(Player player, String actor) {
        String ip = currentIp(player);
        addTrustedIp(player.getUniqueId(), player.getName(), ip);
        hook.registerCurrentIp(player);
        newIpChallenge.remove(player.getUniqueId());
        passwordVerified.remove(player.getUniqueId());
        unlock(player, ip);
        audit.log("IP_ADMIN_APPROVED", actor, player.getName(), "ip=" + auditIp(ip));
        alert("alerts.ip-admin-approved", "%actor%", actor, "%player%", player.getName());
    }

    public boolean revoke(UUID uuid, String name, Player online) {
        data.set(path(uuid, "trusted-ip-hashes"), new ArrayList<String>());
        data.set(path(uuid, "trusted-ip-meta"), null);
        data.set(path(uuid, "trusted-ips"), null);
        data.set(path(uuid, "last-totp-step"), 0L);
        boolean hookResult = hook.invalidateSavedIp(uuid);
        save();
        if (online != null) {
            hook.forceLogout(online);
            clearSession(online);
            scheduleChallenge(online);
        }
        audit.log("TRUST_REVOKED", "ADMIN", name, "premiumIpInvalidated=" + hookResult);
        return hookResult;
    }

    public Enrollment enroll(Player player) { return enroll(player, "ADMIN"); }

    /** Starts a player-owned enrollment. The secret is returned only to the caller so the
     * command layer can deliver it directly to the same player. */
    public Enrollment enrollSelf(Player player) { return enroll(player, player == null ? "SELF" : player.getName()); }

    private Enrollment enroll(Player player, String actor) {
        if (player == null) return null;
        UUID uuid = player.getUniqueId();
        if (hasTotp(uuid)) return null;

        Enrollment existing = pendingEnrollment(player);
        if (existing != null) return existing;

        String secret = TotpUtil.generateSecret(20);
        long expiry = System.currentTimeMillis() + Math.max(120, plugin.getConfig().getInt(
                "security.op-protection.enrollment-expires-seconds", 600)) * 1000L;
        data.set(path(uuid, "name"), player.getName());
        data.set(path(uuid, "pending-totp-secret"), crypto.encrypt(secret));
        data.set(path(uuid, "pending-totp-expires"), expiry);
        save();
        String issuer = plugin.getConfig().getString("security.op-protection.totp-issuer", "Axelity");
        String event = player.getName().equalsIgnoreCase(actor) ? "2FA_SELF_ENROLL_STARTED" : "2FA_ENROLL_STARTED";
        audit.log(event, actor, player.getName(), "expires=" + expiry);
        return new Enrollment(secret, TotpUtil.buildUri(issuer, player.getName(), secret), expiry);
    }

    /** Returns the still-valid pending enrollment so /2fa setup can be repeated safely
     * without rotating the secret and invalidating a code the player is already entering. */
    public Enrollment pendingEnrollment(Player player) {
        if (player == null) return null;
        UUID uuid = player.getUniqueId();
        String encrypted = data.getString(path(uuid, "pending-totp-secret"));
        if (encrypted == null || encrypted.isBlank()) return null;
        long expiry = data.getLong(path(uuid, "pending-totp-expires"));
        if (expiry > 0 && System.currentTimeMillis() > expiry) {
            clearPendingEnrollment(uuid);
            return null;
        }
        String secret = crypto.decrypt(encrypted);
        if (secret == null || secret.isBlank()) {
            clearPendingEnrollment(uuid);
            return null;
        }
        String issuer = plugin.getConfig().getString("security.op-protection.totp-issuer", "Axelity");
        return new Enrollment(secret, TotpUtil.buildUri(issuer, player.getName(), secret), expiry);
    }

    public boolean cancelEnrollment(UUID uuid) {
        boolean had = data.getString(path(uuid, "pending-totp-secret")) != null;
        clearPendingEnrollment(uuid);
        return had;
    }
    private void clearPendingEnrollment(UUID uuid) {
        data.set(path(uuid, "pending-totp-secret"), null);
        data.set(path(uuid, "pending-totp-expires"), null);
        save();
    }
    public boolean hasPendingEnrollment(UUID uuid) {
        String v = data.getString(path(uuid, "pending-totp-secret"));
        return v != null && !v.isBlank();
    }

    public boolean reset2fa(UUID uuid) {
        boolean had = hasTotp(uuid) || hasPendingEnrollment(uuid);
        data.set(path(uuid, "totp-secret"), null);
        data.set(path(uuid, "pending-totp-secret"), null);
        data.set(path(uuid, "pending-totp-expires"), null);
        data.set(path(uuid, "backup-code-hashes"), null);
        data.set(path(uuid, "last-totp-step"), 0L);
        save();
        return had;
    }
    public boolean hasTotp(UUID uuid) { return getSecret(uuid) != null; }
    private String getSecret(UUID uuid) { return crypto.decrypt(data.getString(path(uuid, "totp-secret"))); }

    public List<String> regenerateBackupCodes(UUID uuid, String name) {
        return regenerateBackupCodes(uuid, name, "ADMIN");
    }

    public List<String> regenerateBackupCodes(UUID uuid, String name, String actor) {
        if (!hasTotp(uuid)) return Collections.emptyList();
        List<String> codes = generateBackupCodes(uuid, name);
        save();
        audit.log("BACKUP_CODES_REGENERATED", actor == null ? "ADMIN" : actor, name, "count=" + codes.size());
        return codes;
    }

    private List<String> generateBackupCodes(UUID uuid, String name) {
        int count = Math.max(4, Math.min(20, plugin.getConfig().getInt("security.op-protection.backup-codes.count", 10)));
        List<String> plain = new ArrayList<>();
        List<String> hashes = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            String code = randomBackupCode();
            plain.add(code);
            hashes.add(hashBackup(uuid, code));
        }
        data.set(path(uuid, "name"), name);
        data.set(path(uuid, "backup-code-hashes"), hashes);
        return plain;
    }

    private boolean consumeBackupCode(UUID uuid, String code) {
        if (code == null || code.length() < 8) return false;
        String key = path(uuid, "backup-code-hashes");
        List<String> hashes = new ArrayList<>(data.getStringList(key));
        String candidate = hashBackup(uuid, code);
        boolean removed = hashes.removeIf(h -> crypto.constantTimeEquals(h, candidate));
        if (!removed) return false;
        data.set(key, hashes); save(); return true;
    }

    private String hashBackup(UUID uuid, String code) {
        return crypto.hmacHex("backup-code:" + uuid, normalizeBackup(code));
    }
    private String normalizeBackup(String code) { return code == null ? "" : code.trim().toUpperCase(Locale.ROOT).replace(" ", ""); }
    private String randomBackupCode() {
        final String chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        StringBuilder out = new StringBuilder();
        for (int group = 0; group < 4; group++) {
            if (group > 0) out.append('-');
            for (int i = 0; i < 4; i++) out.append(chars.charAt(random.nextInt(chars.length())));
        }
        return out.toString();
    }

    private long rateLimitRemaining(UUID uuid, String ipFp) {
        long now = System.currentTimeMillis();
        long userUntil = data.getLong(path(uuid, "rate.locked-until"));
        AttemptState ipState = ipAttempts.get(ipFp);
        long ipUntil = ipState == null ? 0 : ipState.lockedUntil;
        long until = Math.max(userUntil, ipUntil);
        long local = until > now ? Math.max(1, (until - now + 999) / 1000) : 0;
        DistributedRateLimiter distributed = plugin.getDistributedRateLimiter();
        long remote = distributed == null ? 0 : distributed.blockedSeconds(uuid, ipFp);
        return Math.max(local, remote);
    }

    /** returns seconds of a newly-triggered lockout, 0 otherwise. */
    private long recordFailure(UUID uuid, String ipFp) {
        int maxAttempts = Math.max(2, plugin.getConfig().getInt("security.op-protection.max-2fa-attempts", 5));
        int failures = data.getInt(path(uuid, "rate.failures")) + 1;
        data.set(path(uuid, "rate.failures"), failures);
        AttemptState ipState = ipAttempts.computeIfAbsent(ipFp, k -> new AttemptState());
        ipState.failures++;
        long lockSeconds = 0;
        if (failures >= maxAttempts) {
            int level = Math.min(10, data.getInt(path(uuid, "rate.lock-level")) + 1);
            long base = Math.max(15, plugin.getConfig().getInt("security.op-protection.lockout-seconds", 120));
            long cap = Math.max(base, plugin.getConfig().getInt("security.op-protection.max-lockout-seconds", 1800));
            lockSeconds = Math.min(cap, base * (1L << Math.min(8, level - 1)));
            data.set(path(uuid, "rate.failures"), 0);
            data.set(path(uuid, "rate.lock-level"), level);
            data.set(path(uuid, "rate.locked-until"), System.currentTimeMillis() + lockSeconds * 1000L);
        }
        if (ipState.failures >= maxAttempts * 2) {
            ipState.failures = 0;
            ipState.lockedUntil = System.currentTimeMillis() + Math.max(60, lockSeconds) * 1000L;
        }
        save();
        DistributedRateLimiter distributed = plugin.getDistributedRateLimiter();
        if (distributed != null) distributed.recordLocal(uuid, ipFp, "2FA_FAILURE");
        return lockSeconds;
    }

    /** Dedicated second-factor verification for sensitive-command step-up. It never changes login state. */
    public StepUpResult verifyStepUp(Player player, String code) {
        if (player == null || !shouldProtect(player)) return StepUpResult.NOT_REQUIRED;
        UUID uuid = player.getUniqueId();
        String ip = currentIp(player);
        if (!hasTotp(uuid)) return StepUpResult.NOT_ENROLLED;
        String fp = fingerprintIp(ip);
        long remaining = rateLimitRemaining(uuid, fp);
        if (remaining > 0) return StepUpResult.RATE_LIMITED;
        String secret = getSecret(uuid);
        long step = TotpUtil.verifyStep(secret, code, Math.max(0, plugin.getConfig().getInt("security.op-protection.totp-window", 1)));
        if (step == Long.MIN_VALUE) {
            recordFailure(uuid, fp);
            audit.log("STEP_UP_2FA_FAILURE", player.getName(), player.getName(), "ip=" + auditIp(ip));
            return StepUpResult.INVALID;
        }
        long lastLogin = data.getLong(path(uuid, "last-totp-step"), 0L);
        long lastStepUp = data.getLong(path(uuid, "last-stepup-totp-step"), 0L);
        if (step <= Math.max(lastLogin, lastStepUp)) {
            recordFailure(uuid, fp);
            audit.log("STEP_UP_TOTP_REPLAY", player.getName(), player.getName(), "ip=" + auditIp(ip));
            return StepUpResult.REPLAYED;
        }
        data.set(path(uuid, "last-stepup-totp-step"), step);
        data.set(path(uuid, "last-totp-step"), step);
        resetRate(uuid, fp);
        save();
        audit.log("STEP_UP_2FA_SUCCESS", player.getName(), player.getName(), "ip=" + auditIp(ip));
        return StepUpResult.SUCCESS;
    }

    private void resetRate(UUID uuid, String ipFp) {
        data.set(path(uuid, "rate.failures"), 0);
        data.set(path(uuid, "rate.lock-level"), 0);
        data.set(path(uuid, "rate.locked-until"), 0L);
        ipAttempts.remove(ipFp);
        save();
    }

    public boolean isLockdown() { return data.getBoolean("system.lockdown", false); }
    public void setLockdown(boolean enabled, String actor) {
        data.set("system.lockdown", enabled); save();
        audit.log("LOCKDOWN_" + (enabled ? "ON" : "OFF"), actor, "*", "enabled=" + enabled);
        alert(enabled ? "alerts.lockdown-on" : "alerts.lockdown-off", "%actor%", actor);
    }

    public String status(Player player) {
        UUID uuid = player.getUniqueId();
        String ip = currentIp(player);
        return "protected=" + shouldProtect(player)
                + ", locked=" + isLocked(player)
                + ", newIp=" + requiresNewIpChallenge(player)
                + ", session2fa=" + requiresSessionTotpChallenge(player)
                + ", passwordStep=" + passwordVerified.contains(uuid)
                + ", premiumIp=" + hook.isCurrentIpRecognized(player)
                + ", rememberedIp=" + isTrustedIp(uuid, ip)
                + ", trustedCount=" + getTrustedIpCount(uuid)
                + ", totp=" + hasTotp(uuid)
                + ", enrollPending=" + hasPendingEnrollment(uuid)
                + ", ip=" + maskIp(ip);
    }

    private String path(UUID uuid, String field) { return "users." + uuid + "." + field; }

    private void alert(String key, String... replacements) {
        String permission = plugin.getConfig().getString("security.alert-permission", "premiumloginforce.alerts");
        for (Player online : Bukkit.getOnlinePlayers()) {
            if (permission == null || permission.isBlank() || online.hasPermission(permission)) {
                lang.send(online, key, replacements);
            }
        }
        WebhookNotifier notifier = plugin.getNotifier();
        if (notifier != null) {
            StringBuilder detail = new StringBuilder(key);
            for (int i = 0; i + 1 < replacements.length; i += 2) detail.append(' ').append(replacements[i]).append('=').append(replacements[i+1]);
            notifier.notify(key, detail.toString());
        }
    }

    public record Enrollment(String secret, String uri, long expiresAt) {}
    public enum StepUpResult { SUCCESS, INVALID, RATE_LIMITED, NOT_ENROLLED, NOT_REQUIRED, REPLAYED }
    public enum VerifyResult {
        SUCCESS, ENROLLMENT_CONFIRMED, APPROVAL_PENDING, INVALID, RATE_LIMITED, NOT_ENROLLED, LOGIN_FIRST,
        NOT_REQUIRED, SAVE_FAILED, REPLAYED, ENROLLMENT_EXPIRED
    }
    private static final class AttemptState { int failures; long lockedUntil; }
}
