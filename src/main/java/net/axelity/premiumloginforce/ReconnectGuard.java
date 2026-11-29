package net.axelity.premiumloginforce;

import org.bukkit.entity.Player;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerQuitEvent;

import java.net.InetSocketAddress;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Connection hardening layer:
 *  - short-lived reconnect throttle
 *  - single-session account lock that rejects the NEW connection while preserving
 *    the already-online session
 *  - pre-login reservations to close the race window between AsyncPreLogin and Join
 *
 * All mutable state used from AsyncPlayerPreLoginEvent is concurrent and all YAML
 * values are cached during reload on the main thread.
 */
public final class ReconnectGuard implements Listener {
    private final PremiumLoginForce plugin;
    private final LanguageManager lang;
    private final AuditLogger audit;
    private final OpSecurityManager security;

    // Anti-reconnect state
    private final Map<UUID, Long> playerExpiry = new ConcurrentHashMap<>();
    private final Map<String, Long> ipExpiry = new ConcurrentHashMap<>();
    private final Map<UUID, String> lastIp = new ConcurrentHashMap<>();
    private final Map<UUID, Integer> deniedAttempts = new ConcurrentHashMap<>();
    private final AtomicLong blockedTotal = new AtomicLong();

    // Single-session state
    private final Map<String, ActiveSession> activeByName = new ConcurrentHashMap<>();
    private final Map<UUID, ActiveSession> activeByUuid = new ConcurrentHashMap<>();
    private final Map<String, Reservation> reservationsByName = new ConcurrentHashMap<>();
    private final Map<UUID, Reservation> reservationsByUuid = new ConcurrentHashMap<>();
    private final AtomicLong duplicateBlockedTotal = new AtomicLong();

    private volatile boolean enabled;
    private volatile long cooldownMillis;
    private volatile String identityMode;
    private volatile String scope;
    private volatile String bypassPermission;
    private volatile boolean maskIp;
    private volatile boolean auditBlocks;
    private volatile int maxTrackedEntries;
    private volatile List<String> messageLines = List.of("&cReconnect too fast. Wait &f%seconds%s&c.");
    private final File settingsFile;

    private volatile boolean singleSessionEnabled = true;
    private volatile String singleSessionIdentityMode = "BOTH";
    private volatile long reservationTimeoutMillis = 30_000L;
    private volatile boolean singleSessionMaskIp = true;
    private volatile boolean singleSessionAudit = true;
    private volatile List<String> singleSessionMessage = List.of(
            "&8&m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
            "&c&l⚠ CUENTA YA CONECTADA",
            "",
            "&7La cuenta &f&l%player% &7ya tiene una sesión activa.",
            "&7No se permiten dos conexiones simultáneas con el mismo usuario.",
            "",
            "&cLa sesión original NO fue desconectada.",
            "&8&m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    );
    private final File singleSessionFile;

    public ReconnectGuard(PremiumLoginForce plugin, LanguageManager lang, AuditLogger audit, OpSecurityManager security) {
        this.plugin = plugin;
        this.lang = lang;
        this.audit = audit;
        this.security = security;
        this.settingsFile = new File(plugin.getDataFolder(), "reconnect.yml");
        this.singleSessionFile = new File(plugin.getDataFolder(), "single-session.yml");

        if (!settingsFile.exists()) {
            try { plugin.saveResource("reconnect.yml", false); }
            catch (Exception e) { plugin.getLogger().warning("No se pudo crear reconnect.yml: " + e.getMessage()); }
        }
        if (!singleSessionFile.exists()) {
            try { plugin.saveResource("single-session.yml", false); }
            catch (Exception e) { plugin.getLogger().warning("No se pudo crear single-session.yml: " + e.getMessage()); }
        }
        reload();
    }

    public void reload() {
        YamlConfiguration settings = YamlConfiguration.loadConfiguration(settingsFile);
        enabled = settings.getBoolean("enabled", true);
        long seconds = Math.max(0L, Math.min(3600L, settings.getLong("cooldown-seconds", 5L)));
        cooldownMillis = seconds * 1000L;
        identityMode = normalizeMode(settings.getString("identity-mode", "UUID"));
        scope = normalizeScope(settings.getString("scope", "ALL"));
        bypassPermission = settings.getString("bypass-permission", "premiumloginforce.reconnect.bypass");
        maskIp = settings.getBoolean("mask-ip-in-message", true);
        auditBlocks = settings.getBoolean("audit-blocked-attempts", true);
        maxTrackedEntries = Math.max(100, Math.min(100000, settings.getInt("max-tracked-entries", 10000)));
        List<String> configured = settings.getStringList("message");
        if (!configured.isEmpty()) messageLines = List.copyOf(configured);

        YamlConfiguration single = YamlConfiguration.loadConfiguration(singleSessionFile);
        singleSessionEnabled = single.getBoolean("enabled", true);
        singleSessionIdentityMode = normalizeSingleMode(single.getString("identity-mode", "BOTH"));
        long reservationSeconds = Math.max(5L, Math.min(120L, single.getLong("reservation-timeout-seconds", 30L)));
        reservationTimeoutMillis = reservationSeconds * 1000L;
        singleSessionMaskIp = single.getBoolean("mask-ip-in-message", true);
        singleSessionAudit = single.getBoolean("audit-blocked-attempts", true);
        List<String> duplicateMessage = single.getStringList("message");
        if (!duplicateMessage.isEmpty()) singleSessionMessage = List.copyOf(duplicateMessage);

        long now = System.currentTimeMillis();
        cleanup(now);
        cleanupReservations(now);
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        long now = System.currentTimeMillis();
        String nameKey = canonical(player.getName());
        String ip = currentIp(player);
        ActiveSession session = new ActiveSession(player.getUniqueId(), player.getName(), ip, now);

        activeByName.put(nameKey, session);
        activeByUuid.put(player.getUniqueId(), session);
        reservationsByName.remove(nameKey);
        reservationsByUuid.remove(player.getUniqueId());
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onQuit(PlayerQuitEvent event) {
        Player player = event.getPlayer();
        String nameKey = canonical(player.getName());
        ActiveSession current = activeByName.get(nameKey);
        if (current != null && current.uuid().equals(player.getUniqueId())) activeByName.remove(nameKey, current);
        activeByUuid.remove(player.getUniqueId());
        reservationsByName.remove(nameKey);
        reservationsByUuid.remove(player.getUniqueId());

        if (!enabled || cooldownMillis <= 0L) return;
        if (bypassPermission != null && !bypassPermission.isBlank() && player.hasPermission(bypassPermission)) return;
        if (scope.equals("PROTECTED_ONLY") && !security.shouldProtect(player)) return;

        long expiresAt = System.currentTimeMillis() + cooldownMillis;
        UUID uuid = player.getUniqueId();
        String ip = currentIp(player);

        if (usesUuid()) playerExpiry.put(uuid, expiresAt);
        if (usesIp() && ip != null) {
            ipExpiry.put(ip, expiresAt);
            lastIp.put(uuid, ip);
        }
        deniedAttempts.remove(uuid);
        enforceCapacity();
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onPreLogin(AsyncPlayerPreLoginEvent event) {
        long now = System.currentTimeMillis();
        UUID uuid = event.getUniqueId();
        String name = event.getName();
        String nameKey = canonical(name);
        String ip = event.getAddress() == null ? null : event.getAddress().getHostAddress();

        Reservation ownReservation = null;
        if (singleSessionEnabled) {
            cleanupReservations(now);

            ActiveSession active = findActive(nameKey, uuid);
            if (active != null) {
                denyDuplicate(event, active, ip, false, now);
                return;
            }

            Reservation reservation = new Reservation(uuid, name, ip, now, now + reservationTimeoutMillis);
            Reservation conflict = reserve(nameKey, uuid, reservation, now);
            if (conflict != null) {
                ActiveSession pseudo = new ActiveSession(conflict.uuid(), conflict.name(), conflict.ip(), conflict.createdAt());
                denyDuplicate(event, pseudo, ip, true, now);
                return;
            }
            ownReservation = reservation;
        }

        if (!enabled || cooldownMillis <= 0L) return;

        long expiresAt = 0L;
        if (usesUuid()) expiresAt = Math.max(expiresAt, playerExpiry.getOrDefault(uuid, 0L));
        if (usesIp() && ip != null) expiresAt = Math.max(expiresAt, ipExpiry.getOrDefault(ip, 0L));

        if (expiresAt <= now) {
            playerExpiry.remove(uuid, expiresAt);
            if (ip != null) ipExpiry.remove(ip, expiresAt);
            deniedAttempts.remove(uuid);
            return;
        }

        if (ownReservation != null) releaseReservation(nameKey, uuid, ownReservation);

        long remainingMs = expiresAt - now;
        long remainingSeconds = Math.max(1L, (remainingMs + 999L) / 1000L);
        int attempts = deniedAttempts.merge(uuid, 1, Integer::sum);
        blockedTotal.incrementAndGet();

        String safeIp = ip == null ? "unknown" : (maskIp ? mask(ip) : ip);
        String message = render(event.getName(), safeIp, remainingSeconds, remainingMs, attempts);
        event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, message);

        if (auditBlocks && audit != null) {
            audit.log("RECONNECT_BLOCK", event.getName(), event.getName(),
                    "remaining=" + remainingSeconds + "s ip=" + safeIp + " attempts=" + attempts + " mode=" + identityMode);
        }
    }

    private ActiveSession findActive(String nameKey, UUID uuid) {
        if (singleUsesName()) {
            ActiveSession byName = activeByName.get(nameKey);
            if (byName != null) return byName;
        }
        if (singleUsesUuid()) {
            ActiveSession byUuid = activeByUuid.get(uuid);
            if (byUuid != null) return byUuid;
        }
        return null;
    }

    /** Returns conflicting reservation, or null if this attempt acquired all required reservations. */
    private Reservation reserve(String nameKey, UUID uuid, Reservation reservation, long now) {
        Reservation nameConflict = null;
        Reservation uuidConflict = null;

        if (singleUsesName()) {
            nameConflict = reservationsByName.putIfAbsent(nameKey, reservation);
            if (nameConflict != null && nameConflict.expiresAt() <= now) {
                reservationsByName.remove(nameKey, nameConflict);
                nameConflict = reservationsByName.putIfAbsent(nameKey, reservation);
            }
            if (nameConflict != null) return nameConflict;
        }

        if (singleUsesUuid()) {
            uuidConflict = reservationsByUuid.putIfAbsent(uuid, reservation);
            if (uuidConflict != null && uuidConflict.expiresAt() <= now) {
                reservationsByUuid.remove(uuid, uuidConflict);
                uuidConflict = reservationsByUuid.putIfAbsent(uuid, reservation);
            }
            if (uuidConflict != null) {
                if (singleUsesName()) reservationsByName.remove(nameKey, reservation);
                return uuidConflict;
            }
        }
        return null;
    }

    private void releaseReservation(String nameKey, UUID uuid, Reservation reservation) {
        if (singleUsesName()) reservationsByName.remove(nameKey, reservation);
        if (singleUsesUuid()) reservationsByUuid.remove(uuid, reservation);
    }

    private void denyDuplicate(AsyncPlayerPreLoginEvent event, ActiveSession active, String incomingIp, boolean reservationConflict, long now) {
        duplicateBlockedTotal.incrementAndGet();
        String safeIncoming = incomingIp == null ? "unknown" : (singleSessionMaskIp ? mask(incomingIp) : incomingIp);
        String safeActive = active.ip() == null ? "unknown" : (singleSessionMaskIp ? mask(active.ip()) : active.ip());
        long ageSeconds = Math.max(0L, (now - active.joinedAt()) / 1000L);
        String message = renderSingleSession(event.getName(), active.name(), safeIncoming, safeActive, ageSeconds, reservationConflict);
        event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, message);

        if (singleSessionAudit && audit != null) {
            audit.log("DUPLICATE_SESSION_BLOCK", event.getName(), active.name(),
                    "match=" + singleSessionIdentityMode
                            + " race=" + reservationConflict
                            + " incomingIp=" + safeIncoming
                            + " activeIp=" + safeActive
                            + " activeAge=" + ageSeconds + "s");
        }
    }

    private String renderSingleSession(String player, String onlinePlayer, String ip, String activeIp, long sessionSeconds, boolean reservationConflict) {
        List<String> rendered = new ArrayList<>(singleSessionMessage.size());
        String prefix = lang.prefix();
        for (String line : singleSessionMessage) {
            String value = line == null ? "" : line;
            value = value.replace("%player%", player == null ? "unknown" : player)
                    .replace("%online_player%", onlinePlayer == null ? "unknown" : onlinePlayer)
                    .replace("%ip%", ip == null ? "unknown" : ip)
                    .replace("%active_ip%", activeIp == null ? "unknown" : activeIp)
                    .replace("%session_seconds%", Long.toString(sessionSeconds))
                    .replace("%race%", Boolean.toString(reservationConflict))
                    .replace("%prefix%", prefix == null ? "" : prefix);
            rendered.add(value);
        }
        return lang.color(String.join("\n", rendered));
    }

    public boolean isEnabled() { return enabled; }
    public long cooldownSeconds() { return cooldownMillis / 1000L; }
    public String identityMode() { return identityMode; }
    public String scope() { return scope; }
    public long blockedTotal() { return blockedTotal.get(); }
    public boolean singleSessionEnabled() { return singleSessionEnabled; }
    public long duplicateBlockedTotal() { return duplicateBlockedTotal.get(); }

    public int activeEntries() {
        cleanup(System.currentTimeMillis());
        return playerExpiry.size() + ipExpiry.size();
    }

    public boolean clear(UUID uuid) {
        boolean removed = playerExpiry.remove(uuid) != null;
        String ip = lastIp.remove(uuid);
        if (ip != null) removed |= ipExpiry.remove(ip) != null;
        deniedAttempts.remove(uuid);
        return removed;
    }

    public void clearAll() {
        playerExpiry.clear();
        ipExpiry.clear();
        lastIp.clear();
        deniedAttempts.clear();
    }

    public String statusLine() {
        return "enabled=" + enabled + " cooldown=" + cooldownSeconds() + "s mode=" + identityMode
                + " scope=" + scope + " active=" + activeEntries() + " blocked=" + blockedTotal()
                + " singleSession=" + singleSessionEnabled + " duplicateBlocked=" + duplicateBlockedTotal();
    }

    private String render(String player, String ip, long seconds, long milliseconds, int attempts) {
        List<String> rendered = new ArrayList<>(messageLines.size());
        String prefix = lang.prefix();
        for (String line : messageLines) {
            String value = line == null ? "" : line;
            value = value.replace("%player%", player == null ? "unknown" : player)
                    .replace("%seconds%", Long.toString(seconds))
                    .replace("%milliseconds%", Long.toString(milliseconds))
                    .replace("%cooldown%", Long.toString(cooldownSeconds()))
                    .replace("%attempts%", Integer.toString(attempts))
                    .replace("%ip%", ip == null ? "unknown" : ip)
                    .replace("%prefix%", prefix == null ? "" : prefix);
            rendered.add(value);
        }
        return lang.color(String.join("\n", rendered));
    }

    private String currentIp(Player player) {
        try {
            InetSocketAddress address = player.getAddress();
            if (address == null || address.getAddress() == null) return null;
            return address.getAddress().getHostAddress();
        } catch (Throwable ignored) { return null; }
    }

    private String mask(String ip) {
        if (ip == null || ip.isBlank()) return "unknown";
        if (ip.contains(".")) {
            String[] p = ip.split("\\.");
            if (p.length == 4) return p[0] + "." + p[1] + ".x.x";
        }
        if (ip.contains(":")) {
            String[] p = ip.split(":");
            return (p.length > 0 ? p[0] : "") + ":" + (p.length > 1 ? p[1] : "") + ":…";
        }
        return "hidden";
    }

    private String canonical(String name) {
        return name == null ? "" : name.trim().toLowerCase(Locale.ROOT);
    }

    private void cleanup(long now) {
        playerExpiry.entrySet().removeIf(e -> e.getValue() <= now);
        ipExpiry.entrySet().removeIf(e -> e.getValue() <= now);
        lastIp.entrySet().removeIf(e -> !playerExpiry.containsKey(e.getKey()) && !ipExpiry.containsKey(e.getValue()));
        deniedAttempts.keySet().removeIf(uuid -> !playerExpiry.containsKey(uuid));
    }

    private void cleanupReservations(long now) {
        reservationsByName.entrySet().removeIf(e -> e.getValue().expiresAt() <= now);
        reservationsByUuid.entrySet().removeIf(e -> e.getValue().expiresAt() <= now);
    }

    private void enforceCapacity() {
        if (playerExpiry.size() + ipExpiry.size() <= maxTrackedEntries) return;
        cleanup(System.currentTimeMillis());
        if (playerExpiry.size() + ipExpiry.size() <= maxTrackedEntries) return;
        playerExpiry.entrySet().stream().sorted(Map.Entry.comparingByValue())
                .limit(Math.max(1, playerExpiry.size() / 10L)).map(Map.Entry::getKey).toList().forEach(playerExpiry::remove);
        ipExpiry.entrySet().stream().sorted(Map.Entry.comparingByValue())
                .limit(Math.max(1, ipExpiry.size() / 10L)).map(Map.Entry::getKey).toList().forEach(ipExpiry::remove);
    }

    private boolean usesUuid() { return identityMode.equals("UUID") || identityMode.equals("BOTH"); }
    private boolean usesIp() { return identityMode.equals("IP") || identityMode.equals("BOTH"); }
    private boolean singleUsesName() { return singleSessionIdentityMode.equals("USERNAME") || singleSessionIdentityMode.equals("BOTH"); }
    private boolean singleUsesUuid() { return singleSessionIdentityMode.equals("UUID") || singleSessionIdentityMode.equals("BOTH"); }

    private String normalizeMode(String value) {
        String mode = value == null ? "UUID" : value.trim().toUpperCase(Locale.ROOT);
        return mode.equals("IP") || mode.equals("BOTH") ? mode : "UUID";
    }

    private String normalizeSingleMode(String value) {
        String mode = value == null ? "BOTH" : value.trim().toUpperCase(Locale.ROOT);
        if (mode.equals("USERNAME") || mode.equals("UUID") || mode.equals("BOTH")) return mode;
        return "BOTH";
    }

    private String normalizeScope(String value) {
        String s = value == null ? "ALL" : value.trim().toUpperCase(Locale.ROOT);
        return s.equals("PROTECTED_ONLY") ? s : "ALL";
    }

    private record ActiveSession(UUID uuid, String name, String ip, long joinedAt) {}
    private record Reservation(UUID uuid, String name, String ip, long createdAt, long expiresAt) {}
}
