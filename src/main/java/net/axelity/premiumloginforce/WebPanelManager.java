package net.axelity.premiumloginforce;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import org.bukkit.Bukkit;
import org.bukkit.configuration.file.YamlConfiguration;

import javax.net.ssl.SSLContext;
import java.io.*;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;

/** Optional local HTTPS security console. Disabled by default and bound to loopback by default. */
public final class WebPanelManager {
    private final PremiumLoginForce plugin;
    private final CryptoUtil crypto;
    private final OpSecurityManager security;
    private final StorageManager storage;
    private final AuditLogger audit;
    private final BackupManager backups;
    private final SecurityMetrics metrics;
    private final File configFile;
    private final File authFile;
    private final SecureRandom random = new SecureRandom();
    private final Map<String, Attempt> attempts = new ConcurrentHashMap<>();
    private final Map<String, Long> authCache = new ConcurrentHashMap<>();
    private final Map<String, Long> adminSessions = new ConcurrentHashMap<>();
    private volatile String adminPasswordHash = "";
    private static final String ADMIN_USER = "root";
    private static final String ADMIN_EMAIL = "contacto@axelity.net";
    private YamlConfiguration config;
    private HttpServer server;
    private ExecutorService webExecutor;
    private volatile String tokenHash;
    private volatile long startedAt;
    private volatile String lastError = "none";

    public WebPanelManager(PremiumLoginForce plugin, CryptoUtil crypto, OpSecurityManager security, StorageManager storage,
                           AuditLogger audit, BackupManager backups, SecurityMetrics metrics) {
        this.plugin = plugin; this.crypto = crypto; this.security = security; this.storage = storage;
        this.audit = audit; this.backups = backups; this.metrics = metrics;
        this.configFile = new File(plugin.getDataFolder(), "web.yml");
        this.authFile = new File(plugin.getDataFolder(), "web-auth.yml");
    }

    public void initialize() {
        if (!configFile.isFile()) plugin.saveResource("web.yml", false);
        reloadConfigOnly();
        loadAuth();
        initializeAdmin();
        if (config.getBoolean("web.enabled", false)) start();
    }

    public synchronized void reload() {
        stop(); reloadConfigOnly(); loadAuth(); initializeAdmin();
        if (config.getBoolean("web.enabled", false)) start();
    }

    private void reloadConfigOnly() { config = YamlConfiguration.loadConfiguration(configFile); }

    private void loadAuth() {
        YamlConfiguration y = YamlConfiguration.loadConfiguration(authFile);
        tokenHash = y.getString("token.hash", "");
        adminPasswordHash = y.getString("admin.password-hash", "");
    }

    private void initializeAdmin() {
        if (adminPasswordHash != null && !adminPasswordHash.isBlank()) return;
        String password = generateAdminPassword();
        setAdminPassword(password, "SYSTEM-BOOTSTRAP");
        plugin.getLogger().warning("[PLF SOC] Cuenta root inicial creada para " + ADMIN_EMAIL + ". Contraseña de un solo uso: " + password);
        plugin.getLogger().warning("[PLF SOC] Guarda esta contraseña ahora. Puedes regenerarla con /plf web admin password.");
    }

    public synchronized String resetAdminPassword(String actor) {
        String password = generateAdminPassword();
        setAdminPassword(password, actor);
        adminSessions.clear();
        return password;
    }

    private String generateAdminPassword() {
        byte[] bytes = new byte[24]; random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private void setAdminPassword(String password, String actor) {
        int memory = config.getInt("web.auth.argon2.memory-kib", 65536);
        int iterations = config.getInt("web.auth.argon2.iterations", 3);
        int parallelism = config.getInt("web.auth.argon2.parallelism", 1);
        adminPasswordHash = Argon2Util.hash(password, memory, iterations, parallelism);
        YamlConfiguration y = YamlConfiguration.loadConfiguration(authFile);
        y.set("admin.username", ADMIN_USER); y.set("admin.email", ADMIN_EMAIL);
        y.set("admin.password-hash", adminPasswordHash); y.set("admin.updated-at", System.currentTimeMillis());
        try { y.save(authFile); } catch (IOException e) { throw new IllegalStateException("No se pudo guardar web-auth.yml", e); }
        audit.log("WEB_ADMIN_PASSWORD_SET", actor, ADMIN_USER, "argon2id=true");
    }

    public synchronized boolean start() {
        if (server != null) return true;
        try {
            String bind = config.getString("web.bind", "127.0.0.1");
            int port = Math.max(1024, Math.min(65535, config.getInt("web.port", 8765)));
            boolean https = config.getBoolean("web.https.enabled", true);
            boolean allowRemote = config.getBoolean("web.allow-remote", false);
            InetAddress address = InetAddress.getByName(bind);
            if (!address.isLoopbackAddress() && !allowRemote) throw new IllegalStateException("remote bind blocked; set web.allow-remote=true explicitly");
            if (!address.isLoopbackAddress() && !https) throw new IllegalStateException("remote web panel requires HTTPS");
            InetSocketAddress socket = new InetSocketAddress(address, port);
            if (https) {
                SSLContext ssl = new WebCertificateManager(plugin.getDataFolder(), crypto).createContext(bind);
                HttpsServer hs = HttpsServer.create(socket, 20); hs.setHttpsConfigurator(new HttpsConfigurator(ssl)); server = hs;
            } else server = HttpServer.create(socket, 20);
            server.createContext("/", this::handleRoot);
            server.createContext("/passkey.html", this::handlePasskeyPage);
            server.createContext("/passkey.js", this::handlePasskeyScript);
            server.createContext("/assets/", this::handleAsset);
            if (plugin.getPasskeys() != null) plugin.getPasskeys().registerWebContexts(server);
            server.createContext("/api/login", this::handleLogin);
            server.createContext("/api/logout", this::handleLogout);
            server.createContext("/api/status", this::handleStatus);
            server.createContext("/api/action", this::handleAction);
            server.createContext("/api/incidents", this::handleIncidents);
            int threads = Math.max(2, Math.min(16, config.getInt("web.worker-threads", 4)));
            webExecutor = Executors.newFixedThreadPool(threads, r -> { Thread t = new Thread(r, "PLF-Web"); t.setDaemon(true); return t; });
            server.setExecutor(webExecutor);
            server.start(); startedAt = System.currentTimeMillis(); lastError = "none";
            audit.log("WEB_PANEL_START", "SYSTEM", "-", "bind=" + bind + ":" + port + " https=" + https);
            return true;
        } catch (Exception ex) {
            lastError = safe(ex.getMessage());
            plugin.getLogger().warning("Web panel no iniciado: " + lastError);
            audit.log("WEB_PANEL_FAIL", "SYSTEM", "-", "error=" + lastError);
            if (server != null) try { server.stop(0); } catch (Exception ignored) {}
            if (webExecutor != null) try { webExecutor.shutdownNow(); } catch (Exception ignored) {}
            webExecutor = null; server = null; return false;
        }
    }

    public synchronized void stop() {
        if (server != null) { server.stop(1); server = null; audit.log("WEB_PANEL_STOP", "SYSTEM", "-", "normal=true"); }
        if (webExecutor != null) { webExecutor.shutdownNow(); webExecutor = null; }
    }

    public boolean isRunning() { return server != null; }
    public boolean hasToken() { return tokenHash != null && !tokenHash.isBlank(); }
    public String statusLine() {
        return "running=" + isRunning() + ", token=" + hasToken() + ", https=" + config.getBoolean("web.https.enabled", true)
                + ", bind=" + config.getString("web.bind", "127.0.0.1") + ":" + config.getInt("web.port", 8765)
                + ", error=" + lastError;
    }

    public synchronized String rotateToken(String actor) {
        byte[] b = new byte[32]; random.nextBytes(b);
        String token = "plf8_" + Base64.getUrlEncoder().withoutPadding().encodeToString(b);
        int memory = config.getInt("web.auth.argon2.memory-kib", 65536);
        int iterations = config.getInt("web.auth.argon2.iterations", 3);
        int parallelism = config.getInt("web.auth.argon2.parallelism", 1);
        tokenHash = Argon2Util.hash(token, memory, iterations, parallelism);
        YamlConfiguration y = new YamlConfiguration();
        y.set("token.hash", tokenHash); y.set("token.rotated-at", System.currentTimeMillis()); y.set("token.rotated-by", actor);
        try { y.save(authFile); } catch (IOException e) { throw new IllegalStateException("No se pudo guardar web-auth.yml", e); }
        audit.log("WEB_TOKEN_ROTATE", actor, "-", "argon2id=true");
        attempts.clear(); authCache.clear();
        return token;
    }

    private void handleRoot(HttpExchange ex) throws IOException {
        if (!method(ex, "GET")) return;
        if (!"/".equals(ex.getRequestURI().getPath()) && !"/index.html".equals(ex.getRequestURI().getPath())) { send(ex,404,"text/plain","Not found"); return; }
        byte[] bytes = resource("web/index.html");
        if (bytes == null) { send(ex,500,"text/plain","Missing web/index.html"); return; }
        secureHeaders(ex.getResponseHeaders());
        send(ex,200,"text/html; charset=utf-8",bytes);
    }


    private void handlePasskeyPage(HttpExchange ex) throws IOException {
        if (!method(ex, "GET")) return;
        byte[] bytes = resource("web/passkey.html");
        if (bytes == null) { send(ex,500,"text/plain","Missing passkey page"); return; }
        secureHeaders(ex.getResponseHeaders()); send(ex,200,"text/html; charset=utf-8",bytes);
    }

    private void handlePasskeyScript(HttpExchange ex) throws IOException {
        if (!method(ex, "GET")) return;
        byte[] bytes = resource("web/passkey.js");
        if (bytes == null) { send(ex,500,"text/plain","Missing passkey script"); return; }
        secureHeaders(ex.getResponseHeaders()); send(ex,200,"application/javascript; charset=utf-8",bytes);
    }

    private void handleAsset(HttpExchange ex) throws IOException {
        if (!method(ex, "GET")) return;
        String path = ex.getRequestURI().getPath().substring("/assets/".length());
        if (!path.matches("[A-Za-z0-9._/-]+") || path.contains("..")) { send(ex,400,"text/plain","Bad asset"); return; }
        byte[] bytes = resource("web/assets/" + path);
        if (bytes == null) { send(ex,404,"text/plain","Not found"); return; }
        String type = path.endsWith(".css") ? "text/css; charset=utf-8" : path.endsWith(".js") ? "application/javascript; charset=utf-8" : path.endsWith(".png") ? "image/png" : "application/octet-stream";
        secureHeaders(ex.getResponseHeaders()); ex.getResponseHeaders().set("Cache-Control", "public, max-age=86400");
        send(ex,200,type,bytes);
    }

    private void handleLogin(HttpExchange ex) throws IOException {
        if (!method(ex, "POST")) return;
        byte[] body = ex.getRequestBody().readNBytes(2049);
        if (body.length > 2048) { sendJson(ex, 413, "{\"ok\":false,\"error\":\"body-too-large\"}"); return; }
        String form = new String(body, StandardCharsets.UTF_8);
        String user = formValue(form, "username");
        String password = formValue(form, "password");
        String remote = remote(ex);
        Attempt a = attempts.computeIfAbsent(remote, k -> new Attempt());
        long now = System.currentTimeMillis();
        if (a.lockedUntil > now) { sendJson(ex, 429, "{\"ok\":false,\"error\":\"rate-limited\"}"); return; }
        boolean identity = user != null && (ADMIN_USER.equalsIgnoreCase(user.trim()) || ADMIN_EMAIL.equalsIgnoreCase(user.trim()));
        boolean valid = identity && password != null && password.length() <= 256 && !adminPasswordHash.isBlank() && Argon2Util.verify(password, adminPasswordHash);
        if (!valid) {
            a.failures++; int max = Math.max(3, config.getInt("web.auth.max-failures", 5));
            if (a.failures >= max) { a.failures = 0; a.lockedUntil = now + Math.max(30, config.getInt("web.auth.lock-seconds", 300))*1000L; }
            audit.log("WEB_ADMIN_LOGIN_FAIL", remote, ADMIN_USER, "locked=" + (a.lockedUntil > now));
            sendJson(ex, 401, "{\"ok\":false,\"error\":\"invalid-credentials\"}"); return;
        }
        a.failures = 0; a.lockedUntil = 0; attempts.remove(remote);
        adminSessions.entrySet().removeIf(entry -> entry.getValue() <= now);
        byte[] raw = new byte[32]; random.nextBytes(raw);
        String session = "plfs_" + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        adminSessions.put(crypto.hmacHex("web-admin-session", session), now + 8L*60L*60L*1000L);
        audit.log("WEB_ADMIN_LOGIN", ADMIN_USER, remote, "session-hours=8");
        sendJson(ex, 200, "{\"ok\":true,\"token\":\"" + j(session) + "\",\"user\":\"root\",\"email\":\"contacto@axelity.net\"}");
    }

    private void handleLogout(HttpExchange ex) throws IOException {
        if (!method(ex, "POST")) return;
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        String session = auth != null && auth.startsWith("Bearer ") ? auth.substring(7).trim() : "";
        if (!session.isBlank()) adminSessions.remove(crypto.hmacHex("web-admin-session", session));
        sendJson(ex, 200, "{\"ok\":true}");
    }

    private void handleStatus(HttpExchange ex) throws IOException {
        if (!method(ex, "GET")) return;
        if (!authorize(ex)) return;
        SecurityMetrics.Snapshot s = metrics.get();
        StringBuilder json = new StringBuilder(2048);
        json.append('{')
                .append("\"version\":\"").append(j(plugin.getDescription().getVersion())).append("\",")
                .append("\"time\":").append(System.currentTimeMillis()).append(',')
                .append("\"uptime_ms\":").append(startedAt == 0 ? 0 : System.currentTimeMillis()-startedAt).append(',')
                .append("\"lockdown\":").append(s.lockdown()).append(',')
                .append("\"storage\":\"").append(j(s.storageMode())).append("\",")
                .append("\"storage_ready\":").append(s.storageReady()).append(',')
                .append("\"protected_online\":").append(s.protectedOnline()).append(',')
                .append("\"locked_online\":").append(s.lockedOnline()).append(',')
                .append("\"soc_open\":").append(plugin.getIncidentResponse()==null?0:plugin.getIncidentResponse().openCount()).append(',')
                .append("\"soc_critical\":").append(plugin.getIncidentResponse()==null?0:plugin.getIncidentResponse().criticalOpenCount()).append(',')
                .append("\"maintenance\":").append(plugin.getMaintenanceWindow()!=null&&plugin.getMaintenanceWindow().active()).append(',')
                .append("\"maintenance_seconds\":").append(plugin.getMaintenanceWindow()==null?0:plugin.getMaintenanceWindow().remainingSeconds()).append(',')
                .append("\"adaptive\":\"").append(j(plugin.getAdaptiveDefense()==null?"OFF":plugin.getAdaptiveDefense().mode())).append("\",")
                .append("\"players\":[");
        boolean first = true;
        for (SecurityMetrics.PlayerRow p : s.players()) {
            if (!first) json.append(','); first = false;
            json.append('{').append("\"name\":\"").append(j(p.name())).append("\",\"ip\":\"").append(j(p.ip()))
                    .append("\",\"locked\":").append(p.locked()).append(",\"new_ip\":").append(p.newIp())
                    .append(",\"two_factor\":").append(p.twoFactor()).append(",\"risk\":").append(p.risk())
                    .append(",\"risk_level\":\"").append(j(p.riskLevel())).append("\"}");
        }
        json.append("]}");
        secureHeaders(ex.getResponseHeaders()); send(ex,200,"application/json; charset=utf-8",json.toString());
    }

    private void handleIncidents(HttpExchange ex) throws IOException {
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod()) && !"POST".equalsIgnoreCase(ex.getRequestMethod())) { ex.getResponseHeaders().set("Allow", "GET, POST"); send(ex,405,"text/plain","Method not allowed"); return; }
        if (!authorize(ex)) return;
        IncidentResponseManager irm = plugin.getIncidentResponse();
        if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
            if (!config.getBoolean("web.soc.incident-actions.enabled", false)) { sendJson(ex,403,"{\"ok\":false,\"error\":\"incident-actions-disabled\"}"); return; }
            byte[] raw = ex.getRequestBody().readNBytes(4097); if (raw.length > 4096) { sendJson(ex,413,"{\"ok\":false,\"error\":\"body-too-large\"}"); return; }
            String form = new String(raw, StandardCharsets.UTF_8); String id = formValue(form,"id"); String action = formValue(form,"action");
            if (irm == null || id == null || !id.matches("[A-Za-z0-9_-]{1,80}")) { sendJson(ex,400,"{\"ok\":false,\"error\":\"invalid-incident\"}"); return; }
            boolean changed = "acknowledge".equals(action) ? irm.acknowledge(id, ADMIN_USER) : "close".equals(action) ? irm.close(id, ADMIN_USER, formValue(form,"note")) : false;
            if (!changed) { sendJson(ex,400,"{\"ok\":false,\"error\":\"action-not-applied\"}"); return; }
            sendJson(ex,200,"{\"ok\":true}"); return;
        }
        String detailId = ex.getRequestURI().getQuery();
        if (detailId != null && detailId.startsWith("id=")) {
            String id; try { id = java.net.URLDecoder.decode(detailId.substring(3), StandardCharsets.UTF_8); } catch (Exception err) { id = ""; }
            IncidentResponseManager.Incident i = irm == null ? null : irm.get(id);
            if (i == null) { sendJson(ex,404,"{\"ok\":false,\"error\":\"not-found\"}"); return; }
            StringBuilder detail = new StringBuilder("{\"item\":{");
            detail.append("\"id\":\"").append(j(i.id())).append("\",\"type\":\"").append(j(i.type())).append("\",\"severity\":\"").append(i.severity().name()).append("\",\"status\":\"").append(i.status().name()).append("\",\"player\":\"").append(j(i.player())).append("\",\"actor\":\"").append(j(i.actor())).append("\",\"summary\":\"").append(j(i.summary())).append("\",\"created\":").append(i.created()).append(",\"last_seen\":").append(i.lastSeen()).append(",\"occurrences\":").append(i.occurrences()).append(",\"acknowledged_by\":\"").append(j(i.acknowledgedBy())).append("\",\"closed_by\":\"").append(j(i.closedBy())).append("\",\"close_note\":\"").append(j(i.closeNote())).append("\",\"metadata\":{");
            boolean mf=true; for (Map.Entry<String,String> e : i.metadata().entrySet()) { if(!mf) detail.append(','); mf=false; detail.append('\"').append(j(e.getKey())).append("\":\"").append(j(e.getValue())).append('\"'); }
            detail.append("}}}"); sendJson(ex,200,detail.toString()); return;
        }
        int limit = Math.max(1, Math.min(100, config.getInt("web.soc.incident-limit", config.getInt("web.v7.incident-limit", 25))));
        StringBuilder json = new StringBuilder(4096);
        json.append("{\"open\":").append(irm == null ? 0 : irm.openCount())
                .append(",\"critical\":").append(irm == null ? 0 : irm.criticalOpenCount())
                .append(",\"items\":[");
        boolean first=true; int shown=0;
        if (irm != null) for (IncidentResponseManager.Incident i : irm.list(false)) {
            if (shown++ >= limit) break;
            if(!first) json.append(','); first=false;
            json.append('{')
                    .append("\"id\":\"").append(j(i.id())).append("\",")
                    .append("\"type\":\"").append(j(i.type())).append("\",")
                    .append("\"severity\":\"").append(j(i.severity().name())).append("\",")
                    .append("\"status\":\"").append(j(i.status().name())).append("\",")
                    .append("\"player\":\"").append(j(i.player())).append("\",")
                    .append("\"summary\":\"").append(j(i.summary())).append("\",")
                    .append("\"occurrences\":").append(i.occurrences()).append(',')
                    .append("\"last_seen\":").append(i.lastSeen())
                    .append('}');
        }
        json.append("]}");
        sendJson(ex,200,json.toString());
    }

    private void handleAction(HttpExchange ex) throws IOException {
        if (!method(ex, "POST")) return;
        if (!authorize(ex)) return;
        if (!config.getBoolean("web.actions.enabled", false)) { sendJson(ex,403,"{\"ok\":false,\"error\":\"actions-disabled\"}"); return; }
        byte[] body = ex.getRequestBody().readNBytes(4097);
        if (body.length > 4096) { sendJson(ex,413,"{\"ok\":false,\"error\":\"body-too-large\"}"); return; }
        String action = formValue(new String(body, StandardCharsets.UTF_8), "action");
        if (action == null) { sendJson(ex,400,"{\"ok\":false,\"error\":\"missing-action\"}"); return; }
        switch (action) {
            case "lockdown_on" -> Bukkit.getScheduler().runTask(plugin, () -> security.setLockdown(true, "WEB"));
            case "lockdown_off" -> Bukkit.getScheduler().runTask(plugin, () -> security.setLockdown(false, "WEB"));
            case "backup_create" -> Bukkit.getScheduler().runTask(plugin, () -> backups.create("WEB"));
            case "storage_sync" -> CompletableFuture.runAsync(storage::syncNow);
            case "audit_verify" -> { AuditLogger.Verification v = audit.verifyCurrentLog(); sendJson(ex,200,"{\"ok\":" + v.valid() + ",\"entries\":" + v.entries() + ",\"reason\":\"" + j(v.reason()) + "\"}"); return; }
            default -> { sendJson(ex,400,"{\"ok\":false,\"error\":\"unknown-action\"}"); return; }
        }
        audit.log("WEB_ACTION", remote(ex), "-", "action=" + action);
        sendJson(ex,202,"{\"ok\":true,\"accepted\":\"" + j(action) + "\"}");
    }

    private boolean authorize(HttpExchange ex) throws IOException {
        String remote = remote(ex);
        Attempt a = attempts.computeIfAbsent(remote, k -> new Attempt());
        long now = System.currentTimeMillis();
        if (a.lockedUntil > now) { sendJson(ex,429,"{\"ok\":false,\"error\":\"rate-limited\"}"); return false; }
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        String token = auth != null && auth.startsWith("Bearer ") ? auth.substring(7).trim() : ex.getRequestHeaders().getFirst("X-PLF-Token");
        if (token != null && token.startsWith("plfs_")) {
            String key = crypto.hmacHex("web-admin-session", token); Long until = adminSessions.get(key);
            if (until != null && until > now) { attempts.remove(remote); return true; }
            adminSessions.remove(key);
        }
        if (!hasToken()) { sendJson(ex,503,"{\"ok\":false,\"error\":\"token-not-initialized\"}"); return false; }
        boolean ok = false;
        String cacheKey = null;
        if (token != null && token.length() <= 200) {
            cacheKey = remote + ":" + crypto.hmacHex("web-auth-cache", token);
            Long cachedUntil = authCache.get(cacheKey);
            if (cachedUntil != null && cachedUntil > now) ok = true;
            else {
                ok = Argon2Util.verify(token, tokenHash);
                if (ok) {
                    long ttl = Math.max(30, Math.min(1800, config.getInt("web.auth.cache-seconds", 300))) * 1000L;
                    authCache.put(cacheKey, now + ttl);
                }
            }
        }
        if (ok) { attempts.remove(remote); return true; }
        a.failures++;
        int max = Math.max(3, config.getInt("web.auth.max-failures", 5));
        if (a.failures >= max) { a.failures = 0; a.lockedUntil = now + Math.max(30, config.getInt("web.auth.lock-seconds", 300))*1000L; }
        audit.log("WEB_AUTH_FAIL", remote, "-", "locked=" + (a.lockedUntil > now));
        sendJson(ex,401,"{\"ok\":false,\"error\":\"unauthorized\"}"); return false;
    }

    private boolean method(HttpExchange ex, String allowed) throws IOException {
        if (allowed.equalsIgnoreCase(ex.getRequestMethod())) return true;
        ex.getResponseHeaders().set("Allow", allowed); send(ex,405,"text/plain","Method not allowed"); return false;
    }

    private byte[] resource(String path) throws IOException {
        try (InputStream in = plugin.getResource(path)) { return in == null ? null : in.readAllBytes(); }
    }

    private void secureHeaders(Headers h) {
        h.set("X-Content-Type-Options","nosniff"); h.set("X-Frame-Options","DENY");
        h.set("Referrer-Policy","no-referrer"); h.set("Cache-Control","no-store");
        h.set("Content-Security-Policy","default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'");
    }
    private void sendJson(HttpExchange ex, int status, String body) throws IOException { secureHeaders(ex.getResponseHeaders()); send(ex,status,"application/json; charset=utf-8",body); }
    private void send(HttpExchange ex,int status,String type,String body) throws IOException { send(ex,status,type,body.getBytes(StandardCharsets.UTF_8)); }
    private void send(HttpExchange ex,int status,String type,byte[] body) throws IOException { ex.getResponseHeaders().set("Content-Type",type); ex.sendResponseHeaders(status,body.length); try(OutputStream out=ex.getResponseBody()){out.write(body);} }
    private String remote(HttpExchange ex) { return ex.getRemoteAddress() == null ? "unknown" : String.valueOf(ex.getRemoteAddress().getAddress().getHostAddress()); }
    private String formValue(String body,String key) {
        for (String part : body.split("&")) { String[] kv=part.split("=",2); if(kv.length==2 && kv[0].equals(key)) try{return java.net.URLDecoder.decode(kv[1],StandardCharsets.UTF_8);}catch(Exception ignored){} }
        return null;
    }
    private String j(String s) { if(s==null)return ""; return s.replace("\\","\\\\").replace("\"","\\\"").replace("\n","\\n").replace("\r",""); }
    private String safe(String s) { if(s==null)return "unknown"; s=s.replace('\n',' ').replace('\r',' '); return s.substring(0,Math.min(300,s.length())); }
    private static final class Attempt { int failures; long lockedUntil; }
}
