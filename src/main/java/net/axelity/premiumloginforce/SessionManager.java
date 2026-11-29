package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerQuitEvent;

import java.io.File;
import java.io.IOException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/** Persistent active-session registry with revocation and heartbeat. */
public final class SessionManager implements Listener {
    private final PremiumLoginForce plugin;
    private final PremiumLoginHook hook;
    private final OpSecurityManager security;
    private final RiskEngine risk;
    private final TrustedDeviceManager devices;
    private final CryptoUtil crypto;
    private final AuditLogger audit;
    private final File file;
    private YamlConfiguration data;
    private final Map<UUID, Session> active = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();
    private int taskId = -1;

    public SessionManager(PremiumLoginForce plugin, PremiumLoginHook hook, OpSecurityManager security,
                          RiskEngine risk, TrustedDeviceManager devices, CryptoUtil crypto, AuditLogger audit) {
        this.plugin=plugin; this.hook=hook; this.security=security; this.risk=risk; this.devices=devices; this.crypto=crypto; this.audit=audit;
        this.file = new File(plugin.getDataFolder(), "sessions.yml");
        plugin.getStorageManager().bootstrap("sessions", file);
        reload();
    }

    public synchronized void reload() { data = YamlConfiguration.loadConfiguration(file); }

    public void start() {
        stop();
        if (!plugin.getConfig().getBoolean("sessions.enabled", true)) return;
        long seconds = Math.max(1L, plugin.getConfig().getLong("sessions.heartbeat-seconds", 5L));
        taskId = Bukkit.getScheduler().scheduleSyncRepeatingTask(plugin, this::heartbeat, 20L, seconds * 20L);
    }
    public void stop() { if (taskId != -1) Bukkit.getScheduler().cancelTask(taskId); taskId=-1; }

    private void heartbeat() {
        for (Player p : Bukkit.getOnlinePlayers()) {
            if (security.isLocked(p)) continue;
            if (!Boolean.TRUE.equals(hook.isLoggedIn(p))) continue;
            Session existing = active.get(p.getUniqueId());
            if (existing == null) open(p, "PREMIUMLOGIN");
            else {
                existing.lastSeen = System.currentTimeMillis();
                RiskEngine.Assessment a = risk.assess(p); existing.riskScore=a.score(); existing.riskLevel=a.level();
                devices.observe(p);
            }
        }
    }

    public synchronized Session open(Player player, String method) {
        Session current = active.get(player.getUniqueId());
        if (current != null) return current;
        String id = newSessionId();
        String ip = security.currentIp(player);
        RiskEngine.Assessment a = risk.assess(player);
        String device = devices.enabled() ? devices.shortId(player) : "OFF";
        long now = System.currentTimeMillis();
        Session s = new Session(id, player.getUniqueId(), player.getName(), now, now,
                ip == null ? "unknown" : crypto.hmacHex("session-ip", ip), security.maskIp(ip),
                plugin.getConfig().getString("network-sync.server-name", "server"), device, method, a.score(), a.level());
        active.put(player.getUniqueId(), s);
        saveRecord(s, "ACTIVE", 0L, "-");
        audit.log("SESSION_OPEN", player.getName(), player.getName(), "id="+id+" method="+method+" risk="+a.score());
        plugin.onSecureAuthentication(player, s, method);
        return s;
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent e) { close(e.getPlayer().getUniqueId(), "QUIT", "SYSTEM"); }

    public synchronized boolean close(UUID uuid, String reason, String actor) {
        Session s = active.remove(uuid); if (s == null) return false;
        saveRecord(s, "CLOSED", System.currentTimeMillis(), reason);
        audit.log("SESSION_CLOSE", actor, s.playerName, "id="+s.id+" reason="+reason);
        return true;
    }

    public synchronized boolean revokeById(String sessionId, String actor) {
        Session found = null;
        for (Session s : active.values()) if (s.id.equalsIgnoreCase(sessionId)) { found=s; break; }
        if (found == null) return false;
        Player online = Bukkit.getPlayer(found.uuid);
        close(found.uuid, "REVOKED", actor);
        if (online != null) { hook.forceLogout(online); security.invalidate(online); }
        audit.log("SESSION_REVOKE", actor, found.playerName, "id="+found.id);
        return true;
    }

    public synchronized int revokeAll(UUID uuid, String actor) {
        int n = active.containsKey(uuid) ? 1 : 0;
        Session s = active.get(uuid);
        close(uuid, "REVOKED_ALL", actor);
        Player online = Bukkit.getPlayer(uuid);
        if (online != null) { hook.forceLogout(online); security.invalidate(online); }
        audit.log("SESSION_REVOKE_ALL", actor, s == null ? uuid.toString() : s.playerName, "count="+n);
        return n;
    }

    public Session get(UUID uuid) { return active.get(uuid); }
    public Session findById(String id) { if (id == null) return null; for (Session s : active.values()) if (s.id.equalsIgnoreCase(id)) return s; return null; }
    public List<Session> activeSessions() { return new ArrayList<>(active.values()); }
    public List<Session> activeForName(String name) {
        List<Session> out=new ArrayList<>(); for (Session s:active.values()) if (s.playerName.equalsIgnoreCase(name)) out.add(s); return out;
    }

    public synchronized List<String> history(UUID uuid) {
        List<String> ids = new ArrayList<>();
        String root="users."+uuid+".history";
        if (data.getConfigurationSection(root) != null) ids.addAll(data.getConfigurationSection(root).getKeys(false));
        return ids;
    }

    private void saveRecord(Session s, String status, long closed, String reason) {
        String root="users."+s.uuid+".history."+s.id+".";
        data.set("users."+s.uuid+".name", s.playerName);
        data.set(root+"created", s.createdAt); data.set(root+"last-seen", s.lastSeen); data.set(root+"closed", closed);
        data.set(root+"status", status); data.set(root+"reason", reason); data.set(root+"ip", s.maskedIp);
        data.set(root+"device", s.deviceId); data.set(root+"server", s.server); data.set(root+"method", s.method);
        data.set(root+"risk", s.riskScore); data.set(root+"risk-level", s.riskLevel);
        prune(s.uuid); save();
    }

    private void prune(UUID uuid) {
        String root="users."+uuid+".history";
        if (data.getConfigurationSection(root)==null) return;
        List<String> ids=new ArrayList<>(data.getConfigurationSection(root).getKeys(false));
        ids.sort(Comparator.comparingLong(id -> data.getLong(root+"."+id+".created",0L)));
        int max=Math.max(5,plugin.getConfig().getInt("sessions.max-history-per-user",30));
        long retention=System.currentTimeMillis()-Math.max(1,plugin.getConfig().getInt("sessions.history-retention-days",30))*86400000L;
        for(String id:new ArrayList<>(ids)) if(data.getLong(root+"."+id+".created",0L)<retention){data.set(root+"."+id,null);ids.remove(id);} 
        while(ids.size()>max){data.set(root+"."+ids.remove(0),null);} 
    }
    private synchronized void save(){try{data.save(file);plugin.getStorageManager().queueMirrorSave("sessions",file);}catch(IOException e){plugin.getLogger().warning("No se pudo guardar sessions.yml: "+e.getMessage());}}
    private String newSessionId(){byte[] b=new byte[12];random.nextBytes(b);return Base64.getUrlEncoder().withoutPadding().encodeToString(b);}

    public static final class Session {
        public final String id; public final UUID uuid; public final String playerName; public final long createdAt; public volatile long lastSeen;
        public final String ipFingerprint; public final String maskedIp; public final String server; public final String deviceId; public final String method;
        public volatile int riskScore; public volatile String riskLevel;
        Session(String id, UUID uuid, String playerName, long createdAt, long lastSeen, String ipFingerprint, String maskedIp,
                String server, String deviceId, String method, int riskScore, String riskLevel){this.id=id;this.uuid=uuid;this.playerName=playerName;this.createdAt=createdAt;this.lastSeen=lastSeen;this.ipFingerprint=ipFingerprint;this.maskedIp=maskedIp;this.server=server;this.deviceId=deviceId;this.method=method;this.riskScore=riskScore;this.riskLevel=riskLevel;}
        public String age(){return java.time.Duration.between(Instant.ofEpochMilli(createdAt),Instant.now()).toSeconds()+"s";}
    }
}
