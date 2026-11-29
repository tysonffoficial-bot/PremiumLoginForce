package net.axelity.premiumloginforce;

import org.bukkit.entity.Player;
import org.bukkit.configuration.file.YamlConfiguration;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Method;
import java.util.*;

/**
 * Server-side trusted connection profile. Vanilla clients expose no secure hardware ID,
 * therefore this is deliberately a risk signal, never a replacement for password/TOTP.
 */
public final class TrustedDeviceManager {
    private final PremiumLoginForce plugin;
    private final CryptoUtil crypto;
    private final AuditLogger audit;
    private final File file;
    private YamlConfiguration data;

    public TrustedDeviceManager(PremiumLoginForce plugin, CryptoUtil crypto, AuditLogger audit) {
        this.plugin = plugin; this.crypto = crypto; this.audit = audit;
        this.file = new File(plugin.getDataFolder(), "devices.yml");
        plugin.getStorageManager().bootstrap("devices", file);
        reload();
    }

    public synchronized void reload() { data = YamlConfiguration.loadConfiguration(file); }
    public boolean enabled() { return plugin.getConfig().getBoolean("trusted-device.enabled", true); }

    public String currentFingerprint(Player player) {
        String brand = signal(player, "getClientBrandName", "unknown");
        String locale = signal(player, "getLocale", "unknown");
        String protocol = signal(player, "getProtocolVersion", "unknown");
        String family = "unknown";
        try {
            String ip = plugin.getSecurityManager().currentIp(player);
            if (ip != null) family = ip.contains(":") ? "ipv6" : "ipv4";
        } catch (Exception ignored) {}
        return crypto.hmacHex("trusted-device:v6:" + player.getUniqueId(), brand + "|" + locale + "|" + protocol + "|" + family);
    }

    public String shortId(Player player) { String fp = currentFingerprint(player); return fp.substring(0, Math.min(12, fp.length())).toUpperCase(Locale.ROOT); }

    public synchronized boolean isTrusted(Player player) {
        if (!enabled()) return true;
        purgeExpired(player.getUniqueId());
        String fp = currentFingerprint(player);
        for (String existing : data.getStringList(path(player.getUniqueId(), "fingerprints")))
            if (crypto.constantTimeEquals(fp, existing)) return true;
        return false;
    }

    public synchronized String trustCurrent(Player player, String actor, String alias) {
        if (!enabled()) return "DISABLED";
        UUID uuid = player.getUniqueId(); purgeExpired(uuid);
        String fp = currentFingerprint(player);
        List<String> list = new ArrayList<>(data.getStringList(path(uuid, "fingerprints")));
        list.removeIf(v -> crypto.constantTimeEquals(v, fp));
        list.add(fp);
        int max = Math.max(1, plugin.getConfig().getInt("trusted-device.max-devices-per-user", 8));
        while (list.size() > max) {
            String oldest = list.remove(0);
            data.set(path(uuid, "meta." + oldest), null);
        }
        data.set(path(uuid, "fingerprints"), list);
        data.set(path(uuid, "name"), player.getName());
        data.set(path(uuid, "meta." + fp + ".alias"), alias == null || alias.isBlank() ? "Device-" + shortId(player) : alias);
        data.set(path(uuid, "meta." + fp + ".trusted-at"), System.currentTimeMillis());
        data.set(path(uuid, "meta." + fp + ".last-seen"), System.currentTimeMillis());
        save();
        audit.log("DEVICE_TRUST", actor, player.getName(), "device=" + shortId(player));
        return shortId(player);
    }

    public synchronized boolean revoke(UUID uuid, String idOrAll) {
        List<String> list = new ArrayList<>(data.getStringList(path(uuid, "fingerprints")));
        if (idOrAll.equalsIgnoreCase("all")) {
            boolean had = !list.isEmpty(); data.set(path(uuid, "fingerprints"), new ArrayList<String>()); data.set(path(uuid, "meta"), null); save(); return had;
        }
        String id = idOrAll.toLowerCase(Locale.ROOT);
        boolean removed = false;
        Iterator<String> it = list.iterator();
        while (it.hasNext()) {
            String fp = it.next();
            if (fp.toLowerCase(Locale.ROOT).startsWith(id)) { it.remove(); data.set(path(uuid, "meta." + fp), null); removed = true; }
        }
        if (removed) { data.set(path(uuid, "fingerprints"), list); save(); }
        return removed;
    }

    public synchronized List<DeviceInfo> list(UUID uuid) {
        purgeExpired(uuid);
        List<DeviceInfo> out = new ArrayList<>();
        for (String fp : data.getStringList(path(uuid, "fingerprints"))) {
            out.add(new DeviceInfo(fp.substring(0, Math.min(12, fp.length())).toUpperCase(Locale.ROOT),
                    data.getString(path(uuid, "meta." + fp + ".alias"), "Device"),
                    data.getLong(path(uuid, "meta." + fp + ".trusted-at"), 0L),
                    data.getLong(path(uuid, "meta." + fp + ".last-seen"), 0L)));
        }
        return out;
    }

    public synchronized void observe(Player player) {
        if (!enabled() || !isTrusted(player)) return;
        String fp = currentFingerprint(player);
        data.set(path(player.getUniqueId(), "meta." + fp + ".last-seen"), System.currentTimeMillis()); save();
    }

    private void purgeExpired(UUID uuid) {
        int days = plugin.getConfig().getInt("trusted-device.expiry-days", 90);
        if (days <= 0) return;
        long cutoff = System.currentTimeMillis() - days * 86400000L;
        List<String> list = new ArrayList<>(data.getStringList(path(uuid, "fingerprints")));
        boolean changed = list.removeIf(fp -> data.getLong(path(uuid, "meta." + fp + ".last-seen"), data.getLong(path(uuid, "meta." + fp + ".trusted-at"), 0L)) < cutoff);
        if (changed) { data.set(path(uuid, "fingerprints"), list); save(); }
    }

    private String signal(Player p, String method, String fallback) {
        try { Method m = p.getClass().getMethod(method); Object v = m.invoke(p); return v == null ? fallback : String.valueOf(v); }
        catch (Throwable ignored) { return fallback; }
    }
    private String path(UUID uuid, String field) { return "users." + uuid + "." + field; }
    private synchronized void save() {
        try { data.save(file); plugin.getStorageManager().queueMirrorSave("devices", file); }
        catch (IOException e) { plugin.getLogger().warning("No se pudo guardar devices.yml: " + e.getMessage()); }
    }

    public record DeviceInfo(String id, String alias, long trustedAt, long lastSeen) {}
}
