package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.entity.Player;

import java.lang.reflect.Method;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** LuckPerms-backed security policy resolver with config fallbacks. */
public final class SecurityProfileManager {
    private final PremiumLoginForce plugin;
    private Object api;
    private Object userManager;
    private volatile boolean luckPermsReady;

    public SecurityProfileManager(PremiumLoginForce plugin) { this.plugin = plugin; hook(); }

    public void reload() { hook(); }

    public void hook() {
        luckPermsReady = false; api = null; userManager = null;
        try {
            org.bukkit.plugin.Plugin lp = Bukkit.getPluginManager().getPlugin("LuckPerms");
            if (lp == null || !lp.isEnabled()) return;
            ClassLoader cl = lp.getClass().getClassLoader();
            Class<?> provider = Class.forName("net.luckperms.api.LuckPermsProvider", true, cl);
            api = provider.getMethod("get").invoke(null);
            userManager = api.getClass().getMethod("getUserManager").invoke(api);
            luckPermsReady = api != null && userManager != null;
        } catch (Throwable t) {
            plugin.getLogger().warning("SecurityProfiles: LuckPerms no disponible: " + t.getClass().getSimpleName());
        }
    }

    public Profile resolve(Player player) {
        String group = resolveGroup(player.getUniqueId());
        String profile;
        boolean providerFailClosed = plugin.getConfig().getBoolean("security-profiles.fail-closed-if-provider-unavailable", true);
        if (!luckPermsReady && providerFailClosed) {
            boolean privilegedFallback = player.isOp();
            String protectPerm = plugin.getConfig().getString("security.op-protection.protect-permission", "premiumloginforce.protected");
            if (protectPerm != null && !protectPerm.isBlank() && player.hasPermission(protectPerm)) privilegedFallback = true;
            profile = privilegedFallback
                    ? plugin.getConfig().getString("security-profiles.fallback-profile-when-provider-unavailable", "critical")
                    : plugin.getConfig().getString("security-profiles.default-profile", "default");
        } else {
            profile = plugin.getConfig().getString("security-profiles.group-to-profile." + group.toLowerCase(Locale.ROOT),
                    plugin.getConfig().getString("security-profiles.default-profile", "default"));
        }
        if (profile == null || profile.isBlank()) profile = "default";
        String base = "security-profiles.profiles." + profile + ".";
        boolean protectedAccount = plugin.getConfig().getBoolean(base + "protected", false);
        boolean critical = plugin.getConfig().getBoolean(base + "critical-account", false)
                || player.hasPermission(plugin.getConfig().getString("critical-alerts.permission", "premiumloginforce.critical"));
        boolean require2fa = plugin.getConfig().getBoolean(base + "require-2fa", protectedAccount);
        boolean require2faEverySession = plugin.getConfig().getBoolean(base + "require-2fa-every-session", false);
        boolean requirePasswordEverySession = plugin.getConfig().getBoolean(base + "require-password-every-session", require2faEverySession);
        int expiry = plugin.getConfig().getInt(base + "trusted-ip-expiry-days",
                plugin.getConfig().getInt("security.op-protection.ip-authentication.trusted-ip-expiry-days", 90));
        int maxIps = plugin.getConfig().getInt(base + "max-trusted-ips",
                plugin.getConfig().getInt("security.op-protection.ip-authentication.max-remembered-ips", 12));
        boolean approval = plugin.getConfig().getBoolean(base + "require-emergency-approval-on-new-ip",
                plugin.getConfig().getBoolean("emergency-approval.default-required", false));
        boolean alertEvery = plugin.getConfig().getBoolean(base + "alert-every-successful-login", critical);
        int deviceWeight = plugin.getConfig().getInt(base + "device-signal-weight", 0);
        return new Profile(group, profile, protectedAccount, critical, require2fa, require2faEverySession,
                requirePasswordEverySession, expiry, maxIps, approval, alertEvery, deviceWeight, luckPermsReady);
    }

    public boolean isCritical(Player player) {
        Profile p = resolve(player);
        if (p.critical()) return true;
        for (String name : plugin.getConfig().getStringList("critical-alerts.users"))
            if (name.equalsIgnoreCase(player.getName())) return true;
        for (String group : plugin.getConfig().getStringList("critical-alerts.groups"))
            if (group.equalsIgnoreCase(p.group())) return true;
        return false;
    }

    public String resolveGroup(UUID uuid) {
        if (!plugin.getConfig().getBoolean("security-profiles.enabled", true)) return "default";
        if (!luckPermsReady) return "default";
        try {
            Object user = invoke(userManager, "getUser", new Class<?>[]{UUID.class}, uuid);
            if (user == null) {
                Object future = invoke(userManager, "loadUser", new Class<?>[]{UUID.class}, uuid);
                if (future instanceof CompletableFuture<?> cf) user = cf.get(1500L, TimeUnit.MILLISECONDS);
            }
            if (user == null) return "default";
            Object primary = invoke(user, "getPrimaryGroup", new Class<?>[0]);
            return primary == null ? "default" : String.valueOf(primary).toLowerCase(Locale.ROOT);
        } catch (Throwable ignored) { return "default"; }
    }

    private Object invoke(Object target, String name, Class<?>[] params, Object... args) throws Exception {
        Method m = target.getClass().getMethod(name, params); m.setAccessible(true); return m.invoke(target, args);
    }

    public boolean luckPermsReady() { return luckPermsReady; }

    public record Profile(String group, String name, boolean protectedAccount, boolean critical,
                          boolean require2fa, boolean require2faEverySession, boolean requirePasswordEverySession,
                          int trustedIpExpiryDays, int maxTrustedIps,
                          boolean requireApprovalOnNewIp, boolean alertEveryLogin,
                          int deviceSignalWeight, boolean providerReady) {}
}
