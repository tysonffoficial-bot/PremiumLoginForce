package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.OfflinePlayer;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.entity.Player;

import java.lang.reflect.Method;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/**
 * Shared hierarchy guard for destructive security administration.
 *
 * A permission alone is intentionally not enough to mutate a higher-ranked or
 * explicitly immune account. LuckPerms weights are resolved for offline users;
 * failures can be configured fail-closed.
 */
public final class SecurityAdminGuard {
    private final PremiumLoginForce plugin;
    private final OpSecurityManager security;
    private final AuditLogger audit;
    private final LanguageManager lang;
    private final LuckPermsBridge groups;

    public SecurityAdminGuard(PremiumLoginForce plugin, OpSecurityManager security, AuditLogger audit, LanguageManager lang) {
        this.plugin = plugin;
        this.security = security;
        this.audit = audit;
        this.lang = lang;
        this.groups = new LuckPermsBridge(plugin);
        this.groups.hook();
    }

    public void reload() { groups.hook(); }
    public String status() { return groups.status(); }

    public boolean allow(CommandSender sender, OfflinePlayer target, String operation) {
        return allow(sender, target, operation, true);
    }

    public boolean allow(CommandSender sender, OfflinePlayer target, String operation, boolean notify) {
        if (target == null) return deny(sender, null, operation, "TARGET_UNKNOWN", notify, "&cNo se pudo resolver el objetivo de seguridad.");
        if (!plugin.getConfig().getBoolean("security-administration.group-protection.enabled", true)) return true;

        boolean console = sender instanceof ConsoleCommandSender;
        if (console && plugin.getConfig().getBoolean("security-administration.group-protection.console-bypasses-protection", true)) return true;

        if (sender instanceof Player actor && !security.canUsePrivilegedCommands(actor)) {
            return deny(sender, target, operation, "ACTOR_SECURITY_LOCKED", notify,
                    "&cDebes completar tu propia autenticación antes de administrar seguridad.");
        }

        String overridePerm = plugin.getConfig().getString("security-administration.permissions.override", "premiumloginforce.security.override");
        boolean override = !console && sender.hasPermission(overridePerm);
        if (override) {
            audit.log("SECURITY_ADMIN_OVERRIDE", sender.getName(), safeName(target), "operation=" + safe(operation));
            return true;
        }

        Player onlineTarget = target.getPlayer();
        String immunePerm = plugin.getConfig().getString("security-administration.permissions.target-immunity", "premiumloginforce.security.immune");
        if (onlineTarget != null && onlineTarget.hasPermission(immunePerm)) {
            return deny(sender, target, operation, "TARGET_IMMUNE", notify,
                    "&c%player% tiene inmunidad de administración de seguridad.");
        }

        GroupInfo tg = groups.resolve(target.getUniqueId());
        boolean failClosed = plugin.getConfig().getBoolean("security-administration.group-protection.fail-closed-if-provider-unavailable", true);
        if (!tg.available() && failClosed && !console) {
            return deny(sender, target, operation, "GROUP_PROVIDER_UNAVAILABLE", notify,
                    "&cLuckPerms no pudo verificarse. Fail-closed bloqueó la operación.");
        }

        Set<String> protectedGroups = lowerSet(plugin.getConfig().getStringList("security-administration.group-protection.protected-groups"));
        if (protectedGroups.contains(tg.group().toLowerCase(Locale.ROOT))) {
            return deny(sender, target, operation, "PROTECTED_GROUP:" + tg.group(), notify,
                    "&c%player% pertenece al grupo protegido &f" + tg.group() + "&c.");
        }

        if (sender instanceof Player actor
                && plugin.getConfig().getBoolean("security-administration.group-protection.deny-same-or-higher-weight", true)) {
            GroupInfo ag = groups.resolve(actor.getUniqueId());
            if (!ag.available() && failClosed) {
                return deny(sender, target, operation, "ACTOR_GROUP_UNAVAILABLE", notify,
                        "&cTu jerarquía LuckPerms no pudo verificarse. Fail-closed bloqueó la operación.");
            }
            if (tg.weight() >= ag.weight()) {
                return deny(sender, target, operation, "SAME_OR_HIGHER:" + ag.weight() + ":" + tg.weight(), notify,
                        "&cNo puedes administrar a &f%player%&c: &f" + tg.group() + " &ctiene igual o mayor jerarquía.");
            }
        }
        return true;
    }

    private boolean deny(CommandSender sender, OfflinePlayer target, String operation, String reason, boolean notify, String message) {
        String name = target == null ? "-" : safeName(target);
        audit.log("SECURITY_ADMIN_DENIED", sender.getName(), name, "operation=" + safe(operation) + " reason=" + safe(reason));
        if (notify) sender.sendMessage(lang.color(lang.prefix() + message.replace("%player%", name)));
        return false;
    }

    private String safeName(OfflinePlayer p) { return p.getName() == null ? p.getUniqueId().toString() : p.getName(); }
    private String safe(String s) { return s == null ? "-" : s.replace('|','/').replace('\n',' '); }
    private static Set<String> lowerSet(List<String> values) {
        Set<String> out = new HashSet<>();
        if (values != null) for (String s : values) if (s != null) out.add(s.toLowerCase(Locale.ROOT));
        return out;
    }

    private record GroupInfo(String group, int weight, boolean available) {}

    private static final class LuckPermsBridge {
        private final PremiumLoginForce plugin;
        private Object api, userManager, groupManager;
        private boolean available;
        private String status = "UNAVAILABLE";
        LuckPermsBridge(PremiumLoginForce plugin) { this.plugin = plugin; }

        void hook() {
            available = false; api = null; userManager = null; groupManager = null; status = "UNAVAILABLE";
            try {
                org.bukkit.plugin.Plugin lp = Bukkit.getPluginManager().getPlugin("LuckPerms");
                if (lp == null || !lp.isEnabled()) { status = "LUCKPERMS_NOT_INSTALLED"; return; }
                ClassLoader cl = lp.getClass().getClassLoader();
                Class<?> provider = Class.forName("net.luckperms.api.LuckPermsProvider", true, cl);
                api = provider.getMethod("get").invoke(null);
                userManager = api.getClass().getMethod("getUserManager").invoke(api);
                groupManager = api.getClass().getMethod("getGroupManager").invoke(api);
                available = api != null && userManager != null;
                status = available ? "LUCKPERMS" : "LUCKPERMS_API_ERROR";
            } catch (Throwable t) {
                status = "LUCKPERMS_ERROR:" + t.getClass().getSimpleName();
                plugin.getLogger().warning("Security Admin Guard: " + status);
            }
        }
        String status() { return status; }

        GroupInfo resolve(UUID uuid) {
            if (!available) return fallback("unknown", false);
            try {
                Object user = invoke(userManager, "getUser", new Class<?>[]{UUID.class}, uuid);
                if (user == null) {
                    Object future = invoke(userManager, "loadUser", new Class<?>[]{UUID.class}, uuid);
                    if (future instanceof CompletableFuture<?> cf) user = cf.get(1800L, TimeUnit.MILLISECONDS);
                }
                if (user == null) return fallback("unknown", false);
                Object primary = invoke(user, "getPrimaryGroup", new Class<?>[0]);
                String group = primary == null ? "default" : String.valueOf(primary).toLowerCase(Locale.ROOT);
                return new GroupInfo(group, weight(group), true);
            } catch (Throwable t) { return fallback("unknown", false); }
        }
        private int weight(String group) {
            int configured = configuredWeight(group);
            if (groupManager == null) return configured;
            try {
                Object g = invoke(groupManager, "getGroup", new Class<?>[]{String.class}, group);
                if (g == null) return configured;
                Object result = invoke(g, "getWeight", new Class<?>[0]);
                if (result instanceof OptionalInt oi && oi.isPresent()) return oi.getAsInt();
                if (result instanceof Optional<?> o && o.isPresent() && o.get() instanceof Number n) return n.intValue();
            } catch (Throwable ignored) {}
            return configured;
        }
        private GroupInfo fallback(String group, boolean ok) { return new GroupInfo(group, configuredWeight(group), ok); }
        private int configuredWeight(String group) {
            return plugin.getConfig().getInt("security-administration.group-protection.fallback-weights." + group.toLowerCase(Locale.ROOT),
                    plugin.getConfig().getInt("security-administration.group-protection.fallback-weights.default", 0));
        }
        private Object invoke(Object target, String name, Class<?>[] params, Object... args) throws Exception {
            Method m = target.getClass().getMethod(name, params); m.setAccessible(true); return m.invoke(target, args);
        }
    }
}
