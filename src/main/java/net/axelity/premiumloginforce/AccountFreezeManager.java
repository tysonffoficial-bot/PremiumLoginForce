package net.axelity.premiumloginforce;

import net.axelity.premiumloginforce.api.events.AccountFreezeEvent;

import org.bukkit.Bukkit;
import org.bukkit.OfflinePlayer;
import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.event.player.PlayerJoinEvent;

import java.io.File;
import java.io.IOException;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/** Persistent account freeze. Frozen accounts cannot obtain a playable session. */
public final class AccountFreezeManager implements Listener {
    private final PremiumLoginForce plugin;
    private final AuditLogger audit;
    private final File file;
    private YamlConfiguration data;
    /** Async-prelogin safe snapshot; Bukkit YamlConfiguration is never read from the async event. */
    private final Set<UUID> frozen = ConcurrentHashMap.newKeySet();

    public AccountFreezeManager(PremiumLoginForce p, AuditLogger a) {
        plugin = p; audit = a;
        file = new File(p.getDataFolder(), "frozen-accounts.yml");
        p.getStorageManager().bootstrap("frozen-accounts", file);
        data = YamlConfiguration.loadConfiguration(file);
        rebuildSnapshot();
    }

    private void rebuildSnapshot() {
        frozen.clear();
        ConfigurationSection sec = data.getConfigurationSection("accounts");
        if (sec == null) return;
        for (String key : sec.getKeys(false)) {
            try { if (data.getBoolean("accounts." + key + ".frozen", false)) frozen.add(UUID.fromString(key)); }
            catch (IllegalArgumentException ignored) {}
        }
    }

    public boolean isFrozen(UUID u) { return u != null && frozen.contains(u); }

    public synchronized void freeze(OfflinePlayer target, String actor, String reason) {
        UUID uuid = target.getUniqueId();
        String r = "accounts." + uuid;
        data.set(r + ".frozen", true); data.set(r + ".name", target.getName());
        data.set(r + ".actor", actor); data.set(r + ".reason", safe(reason));
        data.set(r + ".since", System.currentTimeMillis()); frozen.add(uuid); save();
        Player p = Bukkit.getPlayer(uuid);
        if (p != null) {
            plugin.getPremiumLoginHook().forceLogout(p); plugin.getSecurityManager().invalidate(p);
            if (plugin.getSessionManager() != null) plugin.getSessionManager().revokeAll(uuid, actor);
            p.kickPlayer(color(message(p.getName())));
        }
        audit.log("ACCOUNT_FREEZE", actor, safeName(target), "reason=" + safe(reason));
        Bukkit.getPluginManager().callEvent(new AccountFreezeEvent(uuid, safeName(target), true, actor, safe(reason)));
        timeline(target, "ACCOUNT_FREEZE", reason);
    }

    public synchronized boolean unfreeze(OfflinePlayer target, String actor) {
        UUID uuid = target.getUniqueId(); String r = "accounts." + uuid;
        boolean had = frozen.remove(uuid); data.set(r, null); save();
        if (had) { audit.log("ACCOUNT_UNFREEZE", actor, safeName(target), "ok=true"); Bukkit.getPluginManager().callEvent(new AccountFreezeEvent(uuid, safeName(target), false, actor, "unfreeze")); timeline(target, "ACCOUNT_UNFREEZE", "actor=" + actor); }
        return had;
    }

    public String status(UUID u) {
        if (!isFrozen(u)) return "ACTIVE";
        String r = "accounts." + u;
        return "FROZEN since=" + new Date(data.getLong(r + ".since")) + " by=" + data.getString(r + ".actor", "-")
                + " reason=" + data.getString(r + ".reason", "-");
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onPreLogin(AsyncPlayerPreLoginEvent e) {
        if (!isFrozen(e.getUniqueId())) return;
        e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, color(message(e.getName())));
        audit.log("FROZEN_PRELOGIN_BLOCK", "SYSTEM", e.getName(), "blocked=true");
    }

    /** Defense in depth in case another plugin changes the async-login result. */
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onJoin(PlayerJoinEvent e) {
        Player p = e.getPlayer(); if (!isFrozen(p.getUniqueId())) return;
        plugin.getPremiumLoginHook().forceLogout(p); plugin.getSecurityManager().invalidate(p);
        Bukkit.getScheduler().runTaskLater(plugin, () -> { if (p.isOnline()) p.kickPlayer(color(message(p.getName()))); }, 1L);
        audit.log("FROZEN_LOGIN_BLOCK", "SYSTEM", p.getName(), "blocked=true"); timeline(p, "FROZEN_LOGIN_BLOCK", "blocked=true");
    }

    private String message(String name) {
        String m = plugin.getConfig().getString("zero-trust.account-freeze.kick-message",
                "&c&lCUENTA CONGELADA\n\n&7Esta cuenta fue bloqueada por seguridad.\n&7Contacta con un administrador autorizado.");
        return m.replace("%player%", name == null ? "-" : name);
    }
    private String color(String s) { return org.bukkit.ChatColor.translateAlternateColorCodes('&', s == null ? "" : s); }
    private void timeline(OfflinePlayer p, String type, String d) { if (plugin.getTimeline() != null) plugin.getTimeline().record(p.getUniqueId(), safeName(p), type, d); }
    private void save() { try { data.save(file); plugin.getStorageManager().queueMirrorSave("frozen-accounts", file); } catch (IOException e) { plugin.getLogger().warning("Freeze save: " + e.getMessage()); } }
    private String safeName(OfflinePlayer p) { return p.getName() == null ? p.getUniqueId().toString() : p.getName(); }
    private String safe(String s) { if (s == null) return "-"; s = s.replace('\n', ' ').replace('\r', ' '); return s.substring(0, Math.min(220, s.length())); }
}
