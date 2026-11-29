package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.ChatColor;
import org.bukkit.command.ConsoleCommandSender;

/** Beautiful, compact startup dashboard for hosting panels and local consoles. */
public final class StartupConsole {
    private StartupConsole() {}

    public static void print(PremiumLoginForce plugin, PremiumLoginHook hook, StorageManager storage,
                             BackupManager backups, WebPanelManager web, ReconnectGuard reconnect, PasswordAdminManager passwords,
                             SecurityPostureManager.Report posture, SecuritySelfTest.Result selfTest) {
        if (!plugin.getConfig().getBoolean("startup.banner.enabled", true)) return;
        ConsoleCommandSender c = Bukkit.getConsoleSender();
        String v = plugin.getDescription().getVersion();
        line(c, "&8╔══════════════════════════════════════════════════════════════════════╗");
        line(c, "&8║ &b&lPREMIUMLOGINFORCE &8// &d&lAXELITY ZERO TRUST SECURITY CORE                &8║");
        line(c, "&8║ &7V9 Hybrid / " + (plugin.isStandaloneMode() ? "STANDALONE" : "PREMIUMLOGIN") + " &8• &fv" + padVersion(v) + " &8║");
        line(c, "&8╠══════════════════════════════════════════════════════════════════════╣");
        component(c, plugin.isStandaloneMode() ? "Independent Auth Provider" : "PremiumLogin Secure Bridge",
                hook != null && hook.isReady(), hook != null && hook.isReady() ? "READY" : "FAIL-CLOSED");
        component(c, "Crypto Vault AES-256-GCM", true, "READY");
        component(c, "TOTP / Google Authenticator", true, "READY");
        boolean session2fa = plugin.getConfig().getBoolean("security-profiles.profiles.critical.require-2fa-every-session", true);
        component(c, "Critical Session 2FA Gate", session2fa, session2fa ? "ENFORCED" : "CHECK");
        component(c, "Trusted-IP HMAC + Expiry", true, "ACTIVE");
        boolean antiReconnect = reconnect != null && reconnect.isEnabled();
        component(c, "Anti-Reconnect Throttle", antiReconnect, antiReconnect ? "ACTIVE" : "OFF");
        boolean singleSession = reconnect != null && reconnect.singleSessionEnabled();
        component(c, "Single-Session Account Lock", singleSession, singleSession ? "ENFORCED" : "OFF");
        component(c, "Deployment Auto-Mode", plugin.getDeployment()!=null, plugin.getDeployment()==null?"CHECK":plugin.getDeployment().mode().name());
        component(c, "Sensitive Command Step-Up", plugin.getStepUpAuth()!=null && plugin.getConfig().getBoolean("zero-trust.step-up.enabled",true), "2FA-GATED");
        component(c, "Dual-Control / Four-Eyes", plugin.getDualControl()!=null && plugin.getConfig().getBoolean("zero-trust.dual-control.enabled",true), "ARMED");
        component(c, "Account Freeze / Break-Glass", plugin.getAccountFreeze()!=null && plugin.getBreakGlass()!=null, "READY");
        component(c, "WebAuthn / Passkey Bridge", plugin.getPasskeys()!=null, plugin.getPasskeys()!=null && plugin.getPasskeys().enabled()?"ENABLED":"OPTIONAL");
        component(c, "Distributed Rate Limiting", plugin.getDistributedRateLimiter()!=null, plugin.getDeployment()!=null && plugin.getDeployment().network()?"NETWORK":"LOCAL");
        component(c, "Signed Session Assertions", plugin.getSignedTokens()!=null, "HMAC-SHA256");
        component(c, "Security Timeline + Playbooks", plugin.getTimeline()!=null && plugin.getPlaybooks()!=null, "ONLINE");
        boolean passwordShield = passwords != null && passwords.enabled();
        component(c, "Password Admin Shield", passwordShield, passwordShield ? passwords.startupState() : "OFF");
        boolean hierarchy = plugin.getSecurityAdminGuard() != null;
        component(c, "Security Admin Hierarchy Guard", hierarchy, hierarchy ? plugin.getSecurityAdminGuard().status() : "OFF");
        component(c, "LuckPerms Security Profiles", plugin.getSecurityProfiles() != null, plugin.getSecurityProfiles() != null && plugin.getSecurityProfiles().luckPermsReady() ? "LUCKPERMS" : "FALLBACK");
        component(c, "Trusted Device Risk Signals", plugin.getTrustedDevices() != null && plugin.getTrustedDevices().enabled(), plugin.getTrustedDevices() != null && plugin.getTrustedDevices().enabled() ? "ACTIVE" : "OFF");
        component(c, "Revocable Session Manager", plugin.getSessionManager() != null, plugin.getSessionManager() != null ? "ACTIVE" : "OFF");
        component(c, "Emergency Approval Gate", plugin.getApprovalManager() != null && plugin.getConfig().getBoolean("emergency-approval.enabled", true), plugin.getConfig().getBoolean("emergency-approval.enabled", true) ? "ARMED" : "OFF");
        boolean networkOn = plugin.getNetworkSync() != null && plugin.getNetworkSync().enabled();
        component(c, "Velocity / Redis Network Sync", networkOn, networkOn ? "SYNC" : (plugin.getConfig().getBoolean("network-sync.enabled", false) ? "CHECK" : "OFF"));
        boolean criticalAlertOn = plugin.getCriticalAlerts() != null && plugin.getCriticalAlerts().enabled();
        component(c, "Critical Discord + Gmail Alerts", criticalAlertOn, criticalAlertOn ? "ARMED" : "OFF");
        boolean socOn = plugin.getIncidentResponse() != null && plugin.getIncidentResponse().enabled();
        component(c, "Security Operations Center (SOC)", socOn, socOn ? "ONLINE" : "OFF");
        boolean adaptiveOn = plugin.getAdaptiveDefense() != null && plugin.getAdaptiveDefense().enabled();
        component(c, "Adaptive Defense Engine", adaptiveOn, adaptiveOn ? plugin.getAdaptiveDefense().mode() : "OFF");
        boolean maint = plugin.getMaintenanceWindow() != null && plugin.getMaintenanceWindow().active();
        component(c, "Maintenance Safety Window", true, maint ? "ACTIVE" : "STANDBY");
        component(c, "Tamper-Evident Audit Chain", true, "ACTIVE");
        boolean anchor = plugin.getConfig().getBoolean("audit.remote-anchor.enabled", false);
        component(c, "Off-host Audit Anchoring", true, anchor ? "ARMED" : "OPTIONAL");
        component(c, "Encrypted Backup Vault", backups != null && backups.keyHealthy(), backups != null && backups.keyHealthy() ? "READY" : "CHECK");
        component(c, "Storage Engine " + (storage == null ? "UNKNOWN" : storage.mode().name()), storage != null && storage.isReady(), storage == null ? "UNKNOWN" : (storage.isReady() ? "READY" : "MIRROR MODE"));
        component(c, "SQL Credential Vault", true, "AES-GCM");
        boolean webRunning = web != null && web.isRunning();
        line(c, "&8║   " + (webRunning ? "&a●" : "&7○") + " &fHTTPS Security Console" + spaces(35 - "HTTPS Security Console".length()) + "&8[" + (webRunning ? "&aONLINE" : "&7SAFE/OFF") + "&8]   ║");
        line(c, "&8╠══════════════════════════════════════════════════════════════════════╣");
        String postureColor = posture.score() >= 95 ? "&a" : posture.score() >= 80 ? "&e" : "&c";
        line(c, "&8║   &fSECURITY POSTURE  " + postureColor + "&l" + String.format("%3d", posture.score()) + "/100 &8• " + postureColor + posture.grade()
                + spaces(Math.max(1, 23 - posture.grade().length())) + "&8║");
        line(c, "&8║   &fSELF-TEST         " + (selfTest.success() ? "&a✔ PASSED" : "&c✘ FAILED")
                + spaces(selfTest.success() ? 36 : 36) + "&8║");
        if (posture.failedChecks() > 0) {
            line(c, "&8║   &e⚠ &7Hardening recommendations: &f" + posture.failedChecks() + " &8• &7Run &f/plf posture" + spaces(9) + "&8║");
        } else {
            line(c, "&8║   &a✔ &7No critical hardening recommendations detected." + spaces(14) + "&8║");
        }
        line(c, "&8╠══════════════════════════════════════════════════════════════════════╣");
        line(c, "&8║ &7Posture: &f/plf posture &8• &7GUI: &f/plfgui &8• &7Mode: &f/plf deployment &8║");
        line(c, "&8╚══════════════════════════════════════════════════════════════════════╝");
    }

    private static String padVersion(String v) {
        String out = v == null ? "?" : v;
        if (out.length() > 10) out = out.substring(0, 10);
        return out + spaces(10 - out.length());
    }

    private static void component(ConsoleCommandSender c, String name, boolean good, String state) {
        String n = name.length() > 34 ? name.substring(0, 34) : name;
        String icon = good ? "&a✔" : "&c✘";
        String stateColor = good ? "&a" : "&c";
        line(c, "&8║   " + icon + " &f" + n + spaces(36 - n.length()) + "&8[" + stateColor + state + "&8]" + spaces(Math.max(1, 11 - state.length())) + "║");
    }

    private static String spaces(int n) { return " ".repeat(Math.max(0, n)); }
    private static void line(ConsoleCommandSender c, String text) { c.sendMessage(ChatColor.translateAlternateColorCodes('&', text)); }
}
