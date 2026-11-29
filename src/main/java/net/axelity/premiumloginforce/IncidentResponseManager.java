package net.axelity.premiumloginforce;

import net.axelity.premiumloginforce.api.events.CriticalAccountLoginEvent;
import net.axelity.premiumloginforce.api.events.SecurityLockdownEvent;
import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;

import java.io.File;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.*;

/**
 * V8 Security Operations Center incident registry. Stores redacted, auditable
 * security incidents without passwords, TOTP secrets, recovery codes or raw IPs.
 */
public final class IncidentResponseManager implements Listener {
    public enum Severity { INFO, LOW, MEDIUM, HIGH, CRITICAL }
    public enum Status { OPEN, ACKNOWLEDGED, CLOSED }

    private final PremiumLoginForce plugin;
    private final AuditLogger audit;
    private final File file;
    private final SecureRandom random = new SecureRandom();
    private YamlConfiguration data;

    public IncidentResponseManager(PremiumLoginForce plugin, AuditLogger audit) {
        this.plugin = plugin;
        this.audit = audit;
        this.file = new File(plugin.getDataFolder(), "incidents.yml");
        plugin.getStorageManager().bootstrap("incidents", file);
        reload();
    }

    public synchronized void reload() { data = YamlConfiguration.loadConfiguration(file); }

    public boolean enabled() { return plugin.getConfig().getBoolean("security-operations.incidents.enabled", true); }

    public synchronized Incident open(String type, Severity severity, String player, String actor, String summary, Map<String,String> metadata) {
        if (!enabled()) return null;
        long now = System.currentTimeMillis();
        long dedupeMs = Math.max(0L, plugin.getConfig().getLong("security-operations.incidents.dedupe-seconds", 30L)) * 1000L;
        Incident duplicate = findRecentOpen(type, player, now - dedupeMs);
        if (duplicate != null) {
            String root = "incidents." + duplicate.id + ".";
            data.set(root + "last-seen", now);
            data.set(root + "occurrences", duplicate.occurrences + 1);
            save();
            return get(duplicate.id);
        }

        String id = newId(now);
        String root = "incidents." + id + ".";
        data.set(root + "type", safe(type));
        data.set(root + "severity", severity.name());
        data.set(root + "status", Status.OPEN.name());
        data.set(root + "player", safe(player));
        data.set(root + "actor", safe(actor));
        data.set(root + "summary", safe(summary));
        data.set(root + "created", now);
        data.set(root + "last-seen", now);
        data.set(root + "occurrences", 1);
        if (metadata != null) for (Map.Entry<String,String> e : metadata.entrySet()) {
            if (e.getKey() == null || e.getValue() == null) continue;
            data.set(root + "meta." + safeKey(e.getKey()), safe(e.getValue()));
        }
        save();
        audit.log("SOC_INCIDENT_OPEN", actor == null ? "SYSTEM" : actor, player == null ? "-" : player,
                "id=" + id + " type=" + safe(type) + " severity=" + severity.name());
        prune();
        return get(id);
    }

    private Incident findRecentOpen(String type, String player, long cutoff) {
        for (Incident i : list(false)) {
            if (i.status == Status.CLOSED) continue;
            if (!i.type.equalsIgnoreCase(safe(type))) continue;
            if (!Objects.equals(i.player.toLowerCase(Locale.ROOT), safe(player).toLowerCase(Locale.ROOT))) continue;
            if (i.lastSeen >= cutoff) return i;
        }
        return null;
    }

    public synchronized Incident get(String id) {
        if (id == null || data.getConfigurationSection("incidents." + id) == null) return null;
        String r = "incidents." + id + ".";
        Severity severity = parseSeverity(data.getString(r + "severity", "INFO"));
        Status status = parseStatus(data.getString(r + "status", "OPEN"));
        Map<String,String> meta = new LinkedHashMap<>();
        ConfigurationSection sec = data.getConfigurationSection(r + "meta");
        if (sec != null) for (String k : sec.getKeys(false)) meta.put(k, data.getString(r + "meta." + k, ""));
        return new Incident(id, data.getString(r + "type", "UNKNOWN"), severity, status,
                data.getString(r + "player", "-"), data.getString(r + "actor", "SYSTEM"),
                data.getString(r + "summary", ""), data.getLong(r + "created", 0L),
                data.getLong(r + "last-seen", 0L), data.getInt(r + "occurrences", 1),
                data.getString(r + "ack-by", ""), data.getString(r + "close-by", ""),
                data.getString(r + "close-note", ""), Map.copyOf(meta));
    }

    public synchronized List<Incident> list(boolean includeClosed) {
        List<Incident> out = new ArrayList<>();
        ConfigurationSection sec = data.getConfigurationSection("incidents");
        if (sec == null) return out;
        for (String id : sec.getKeys(false)) {
            Incident i = get(id);
            if (i != null && (includeClosed || i.status != Status.CLOSED)) out.add(i);
        }
        out.sort(Comparator.comparingLong((Incident i) -> i.lastSeen).reversed());
        return out;
    }

    public synchronized boolean acknowledge(String id, String actor) {
        Incident i = get(id); if (i == null || i.status == Status.CLOSED) return false;
        data.set("incidents." + id + ".status", Status.ACKNOWLEDGED.name());
        data.set("incidents." + id + ".ack-by", safe(actor));
        data.set("incidents." + id + ".ack-at", System.currentTimeMillis());
        save(); audit.log("SOC_INCIDENT_ACK", actor, i.player, "id=" + id); return true;
    }

    public synchronized boolean close(String id, String actor, String note) {
        Incident i = get(id); if (i == null) return false;
        data.set("incidents." + id + ".status", Status.CLOSED.name());
        data.set("incidents." + id + ".close-by", safe(actor));
        data.set("incidents." + id + ".close-note", safe(note));
        data.set("incidents." + id + ".closed-at", System.currentTimeMillis());
        save(); audit.log("SOC_INCIDENT_CLOSE", actor, i.player, "id=" + id); return true;
    }

    public synchronized int purgeClosedOlderThanDays(int days) {
        long cutoff = System.currentTimeMillis() - Math.max(1, days) * 86400000L;
        int removed = 0;
        for (Incident i : list(true)) if (i.status == Status.CLOSED && i.lastSeen < cutoff) {
            data.set("incidents." + i.id, null); removed++;
        }
        if (removed > 0) save();
        return removed;
    }

    public int openCount() { int n=0; for (Incident i:list(false)) if(i.status!=Status.CLOSED)n++; return n; }
    public int criticalOpenCount() { int n=0; for (Incident i:list(false)) if(i.status!=Status.CLOSED && i.severity==Severity.CRITICAL)n++; return n; }

    @EventHandler
    public void onCriticalLogin(CriticalAccountLoginEvent e) {
        if (!plugin.getConfig().getBoolean("security-operations.incidents.capture-critical-logins", true)) return;
        Severity sev = e.getRisk() >= 85 ? Severity.HIGH : Severity.MEDIUM;
        open("CRITICAL_ACCOUNT_LOGIN", sev, e.getPlayer().getName(), "SYSTEM",
                "Acceso exitoso a una cuenta critica", Map.of("session", e.getSessionId(), "risk", Integer.toString(e.getRisk())));
    }

    @EventHandler
    public void onLockdown(SecurityLockdownEvent e) {
        if (!e.isEnabled()) return;
        open("EMERGENCY_LOCKDOWN", Severity.CRITICAL, "-", e.getActor(),
                "Emergency Lockdown activado", Map.of());
    }

    private synchronized void prune() {
        int max = Math.max(100, plugin.getConfig().getInt("security-operations.incidents.max-records", 2000));
        List<Incident> all = list(true);
        if (all.size() <= max) return;
        all.sort(Comparator.comparingLong(i -> i.lastSeen));
        int remove = all.size() - max;
        for (Incident i : all) {
            if (remove <= 0) break;
            if (i.status == Status.CLOSED) { data.set("incidents." + i.id, null); remove--; }
        }
        save();
    }

    private String newId(long now) { byte[] b = new byte[4]; random.nextBytes(b); return "INC-" + Long.toString(now,36).toUpperCase(Locale.ROOT) + "-" + HexFormat.of().formatHex(b).toUpperCase(Locale.ROOT); }
    private Severity parseSeverity(String v) { try { return Severity.valueOf(v.toUpperCase(Locale.ROOT)); } catch (Exception e) { return Severity.INFO; } }
    private Status parseStatus(String v) { try { return Status.valueOf(v.toUpperCase(Locale.ROOT)); } catch (Exception e) { return Status.OPEN; } }
    private String safe(String v) { if (v == null) return "-"; v=v.replace('\n',' ').replace('\r',' ').trim(); return v.substring(0, Math.min(v.length(), 500)); }
    private String safeKey(String v) { return v.replaceAll("[^A-Za-z0-9_-]", "_").substring(0, Math.min(64, v.length())); }
    private synchronized void save() { try { data.save(file); plugin.getStorageManager().queueMirrorSave("incidents", file); } catch (IOException e) { plugin.getLogger().warning("No se pudo guardar incidents.yml: " + e.getMessage()); } }

    public record Incident(String id, String type, Severity severity, Status status, String player, String actor,
                           String summary, long created, long lastSeen, int occurrences, String acknowledgedBy,
                           String closedBy, String closeNote, Map<String,String> metadata) {}
}
