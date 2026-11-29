package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.entity.Player;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Signed Redis pub/sub network synchronizer with timestamp/nonce replay defense.
 * No third-party Redis client is required.
 */
public final class NetworkSyncManager {
    private final PremiumLoginForce plugin;
    private final CryptoUtil crypto;
    private final AuditLogger audit;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final SecureRandom random = new SecureRandom();
    private final Map<String, Long> seenNonces = new ConcurrentHashMap<>();
    private Thread subscriber;

    public NetworkSyncManager(PremiumLoginForce plugin, CryptoUtil crypto, AuditLogger audit) {
        this.plugin = plugin; this.crypto = crypto; this.audit = audit;
    }

    public boolean enabled() {
        return plugin.getConfig().getBoolean("network-sync.enabled", false)
                && "REDIS".equalsIgnoreCase(plugin.getConfig().getString("network-sync.mode", "REDIS"))
                && secretHealthy();
    }

    public void start() {
        stop(); migrateSecrets(); seenNonces.clear();
        if (!enabled()) return;
        running.set(true);
        subscriber = new Thread(this::subscribeLoop, "PLF8-RedisSync");
        subscriber.setDaemon(true); subscriber.start();
    }

    public void stop() { running.set(false); if (subscriber != null) subscriber.interrupt(); subscriber = null; seenNonces.clear(); }
    public void reload() { start(); }

    public String status() {
        if (!plugin.getConfig().getBoolean("network-sync.enabled", false)) return "DISABLED";
        if (!secretHealthy()) return "REDIS:MISCONFIGURED_SECRET";
        return (running.get() ? "REDIS:RUNNING" : "REDIS:STOPPED") + ":REPLAY-GUARDED";
    }

    public void publish(String type, String payload) {
        if (!enabled()) return;
        String server = server();
        long timestamp = System.currentTimeMillis();
        String nonce = randomNonce();
        String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString((payload == null ? "" : payload).getBytes(StandardCharsets.UTF_8));
        String core = type + "|" + server + "|" + timestamp + "|" + nonce + "|" + encoded;
        String message = core + "|" + sign(core);
        Thread t = new Thread(() -> {
            try (Socket s = connect()) {
                Streams st = new Streams(s); auth(st); command(st, "PUBLISH", channel(), message);
                audit.log("NETWORK_PUBLISH", "SYSTEM", "-", "type=" + type + " server=" + server + " nonce=" + shortNonce(nonce));
            } catch (Exception e) {
                audit.log("NETWORK_FAIL", "SYSTEM", "-", "publish=" + type + " error=" + safe(e.getMessage()));
            }
        }, "PLF8-RedisPublish");
        t.setDaemon(true); t.start();
    }

    private void subscribeLoop() {
        while (running.get()) {
            try (Socket s = connect()) {
                Streams st = new Streams(s); auth(st); send(st.out, "SUBSCRIBE", channel()); readResp(st.in);
                while (running.get()) {
                    Object r = readResp(st.in);
                    if (r instanceof List<?> a && a.size() >= 3 && "message".equals(String.valueOf(a.get(0)))) handle(String.valueOf(a.get(2)));
                }
            } catch (Exception e) {
                if (running.get()) {
                    audit.log("NETWORK_RECONNECT", "SYSTEM", "-", "error=" + safe(e.getMessage()));
                    try { Thread.sleep(Math.max(2, plugin.getConfig().getInt("network-sync.redis.reconnect-seconds", 5)) * 1000L); }
                    catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
                }
            }
        }
    }

    private void handle(String msg) {
        if (msg == null || msg.length() > Math.max(1024, plugin.getConfig().getInt("network-sync.security.max-message-bytes", 32768))) {
            audit.log("NETWORK_REJECT", "SYSTEM", "-", "reason=oversize"); return;
        }
        String[] p = msg.split("\\|", 6);
        if (p.length != 6) {
            audit.log("NETWORK_REJECT", "SYSTEM", "-", "reason=legacy-or-malformed fields=" + p.length); return;
        }
        String type = p[0], origin = p[1], timestampText = p[2], nonce = p[3], payload64 = p[4], signature = p[5];
        String core = String.join("|", Arrays.copyOf(p, 5));
        if (!crypto.constantTimeEquals(sign(core), signature)) {
            audit.log("NETWORK_BAD_SIGNATURE", "SYSTEM", "-", "server=" + safe(origin)); return;
        }
        if (server().equals(origin)) return;
        if (!originAllowed(origin)) {
            audit.log("NETWORK_REJECT", "SYSTEM", "-", "reason=origin-not-allowed server=" + safe(origin)); return;
        }

        long timestamp;
        try { timestamp = Long.parseLong(timestampText); }
        catch (NumberFormatException ex) { audit.log("NETWORK_REJECT", "SYSTEM", "-", "reason=bad-timestamp"); return; }
        long now = System.currentTimeMillis();
        long maxSkew = Math.max(5L, plugin.getConfig().getLong("network-sync.security.max-clock-skew-seconds", 45L)) * 1000L;
        if (Math.abs(now - timestamp) > maxSkew) {
            audit.log("NETWORK_REPLAY_REJECT", "SYSTEM", "-", "reason=stale server=" + safe(origin) + " ageMs=" + Math.abs(now-timestamp)); return;
        }

        cleanupNonces(now);
        String replayKey = origin + ":" + nonce;
        if (seenNonces.putIfAbsent(replayKey, now) != null) {
            audit.log("NETWORK_REPLAY_REJECT", "SYSTEM", "-", "reason=nonce-reuse server=" + safe(origin) + " nonce=" + shortNonce(nonce)); return;
        }

        String payload;
        try { payload = new String(Base64.getUrlDecoder().decode(payload64), StandardCharsets.UTF_8); }
        catch (Exception e) { audit.log("NETWORK_REJECT", "SYSTEM", "-", "reason=bad-base64"); return; }
        Bukkit.getScheduler().runTask(plugin, () -> apply(type, payload, origin));
    }

    private void cleanupNonces(long now) {
        long ttl = Math.max(60L, plugin.getConfig().getLong("network-sync.security.replay-cache-seconds", 180L)) * 1000L;
        int max = Math.max(256, plugin.getConfig().getInt("network-sync.security.max-seen-nonces", 10000));
        seenNonces.entrySet().removeIf(e -> now - e.getValue() > ttl);
        if (seenNonces.size() > max) {
            List<Map.Entry<String,Long>> list = new ArrayList<>(seenNonces.entrySet());
            list.sort(Map.Entry.comparingByValue());
            for (int i = 0; i < list.size() - max; i++) seenNonces.remove(list.get(i).getKey(), list.get(i).getValue());
        }
    }

    private boolean originAllowed(String origin) {
        List<String> allowed = plugin.getConfig().getStringList("network-sync.security.allowed-servers");
        if (allowed == null || allowed.isEmpty()) return true;
        for (String s : allowed) if (s != null && s.equalsIgnoreCase(origin)) return true;
        return false;
    }

    private void apply(String type, String payload, String origin) {
        try {
            switch (type) {
                case "LOCKDOWN_ON" -> plugin.getSecurityManager().setLockdown(true, "NETWORK:" + origin);
                case "LOCKDOWN_OFF" -> plugin.getSecurityManager().setLockdown(false, "NETWORK:" + origin);
                case "REVOKE" -> {
                    String[] x = payload.split(";", 2); UUID u = UUID.fromString(x[0]); String n = x.length > 1 ? x[1] : u.toString();
                    Player online = Bukkit.getPlayer(u); plugin.getSecurityManager().revoke(u, n, online);
                }
                case "SESSION_REVOKE" -> plugin.getSessionManager().revokeById(payload, "NETWORK:" + origin);
                case "PASSWORD_CHANGED" -> {
                    String[] x = payload.split(";", 2); UUID u = UUID.fromString(x[0]); Player online = Bukkit.getPlayer(u);
                    plugin.getSecurityManager().revoke(u, x.length > 1 ? x[1] : u.toString(), online);
                }
                case "RATE_HIT" -> { if (plugin.getDistributedRateLimiter() != null) plugin.getDistributedRateLimiter().applyRemote(payload, origin); }
                case "FREEZE" -> { String[] x=payload.split(";",3); UUID u=UUID.fromString(x[0]); org.bukkit.OfflinePlayer off=Bukkit.getOfflinePlayer(u); plugin.getAccountFreeze().freeze(off,"NETWORK:"+origin,x.length>2?x[2]:"remote freeze"); }
                case "UNFREEZE" -> { UUID u=UUID.fromString(payload.split(";",2)[0]); plugin.getAccountFreeze().unfreeze(Bukkit.getOfflinePlayer(u),"NETWORK:"+origin); }
                default -> { return; }
            }
            audit.log("NETWORK_APPLY", "NETWORK:" + origin, "-", "type=" + type);
        } catch (Exception e) {
            audit.log("NETWORK_APPLY_FAIL", "NETWORK:" + origin, "-", "type=" + type + " error=" + safe(e.getMessage()));
        }
    }

    private String configuredSecret() {
        String secret = crypto.decrypt(plugin.getConfig().getString("network-sync.shared-secret-encrypted", ""));
        if (secret == null || secret.isBlank()) secret = plugin.getConfig().getString("network-sync.shared-secret", "");
        return secret == null ? "" : secret;
    }
    private boolean secretHealthy() { String secret = configuredSecret(); return secret.length() >= 32 && !secret.startsWith("CAMBIA_"); }
    /**
     * Network signatures MUST depend only on the explicitly shared network secret, not on master.key.
     * Each backend is expected to have its own local vault key while still interoperating over Redis.
     */
    private String sign(String core) {
        try {
            String secret = configuredSecret();
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            String scoped = "PremiumLoginForce:redis:v8\0" + channel() + "\0" + core;
            return CryptoUtil.hex(mac.doFinal(scoped.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("Redis HMAC unavailable", e);
        }
    }

    private synchronized void migrateSecrets() {
        boolean changed = false;
        String secret = plugin.getConfig().getString("network-sync.shared-secret", "");
        String enc = plugin.getConfig().getString("network-sync.shared-secret-encrypted", "");
        if (secret != null && !secret.isBlank() && !secret.startsWith("CAMBIA_") && (enc == null || enc.isBlank())) {
            plugin.getConfig().set("network-sync.shared-secret-encrypted", crypto.encrypt(secret)); plugin.getConfig().set("network-sync.shared-secret", ""); changed = true;
        }
        String pass = plugin.getConfig().getString("network-sync.redis.password", "");
        String penc = plugin.getConfig().getString("network-sync.redis.password-encrypted", "");
        if (pass != null && !pass.isBlank() && (penc == null || penc.isBlank())) {
            plugin.getConfig().set("network-sync.redis.password-encrypted", crypto.encrypt(pass)); plugin.getConfig().set("network-sync.redis.password", ""); changed = true;
        }
        if (changed) plugin.saveConfig();
    }

    private Socket connect() throws Exception {
        String host = plugin.getConfig().getString("network-sync.redis.host", "127.0.0.1");
        int port = plugin.getConfig().getInt("network-sync.redis.port", 6379);
        int timeout = Math.max(1000, plugin.getConfig().getInt("network-sync.redis.connect-timeout-ms", 4000));
        boolean tls = plugin.getConfig().getBoolean("network-sync.redis.ssl", false);
        if (plugin.getConfig().getBoolean("network-sync.security.require-tls-for-remote", false) && !isLocalHost(host) && !tls)
            throw new IOException("Remote Redis requires TLS by policy");
        if (!tls) {
            Socket s = new Socket(); s.connect(new InetSocketAddress(host, port), timeout); s.setSoTimeout(0); return s;
        }
        SSLSocket ssl = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
        ssl.connect(new InetSocketAddress(host, port), timeout); ssl.setSoTimeout(0);
        ssl.setEnabledProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
        SSLParameters params = ssl.getSSLParameters();
        if (plugin.getConfig().getBoolean("network-sync.security.verify-tls-hostname", true)) params.setEndpointIdentificationAlgorithm("HTTPS");
        ssl.setSSLParameters(params); ssl.startHandshake(); return ssl;
    }

    private void auth(Streams st) throws Exception {
        String pass = crypto.decrypt(plugin.getConfig().getString("network-sync.redis.password-encrypted", ""));
        if (pass == null || pass.isBlank()) pass = plugin.getConfig().getString("network-sync.redis.password", "");
        String user = plugin.getConfig().getString("network-sync.redis.username", "");
        if (pass != null && !pass.isBlank()) {
            if (user != null && !user.isBlank()) command(st, "AUTH", user, pass);
            else command(st, "AUTH", pass);
        }
        int db = plugin.getConfig().getInt("network-sync.redis.database", 0); if (db > 0) command(st, "SELECT", Integer.toString(db));
    }

    private Object command(Streams st, String... args) throws Exception { send(st.out, args); return readResp(st.in); }
    private void send(OutputStream out, String... args) throws IOException {
        StringBuilder b = new StringBuilder("*").append(args.length).append("\r\n");
        for (String a : args) { byte[] d = a.getBytes(StandardCharsets.UTF_8); b.append('$').append(d.length).append("\r\n").append(a).append("\r\n"); }
        out.write(b.toString().getBytes(StandardCharsets.UTF_8)); out.flush();
    }
    private Object readResp(InputStream in) throws Exception {
        int t = in.read(); if (t < 0) throw new EOFException(); String line = readLine(in);
        return switch (t) {
            case '+' -> line;
            case '-' -> throw new IOException("Redis: " + line);
            case ':' -> Long.parseLong(line);
            case '$' -> { int n = Integer.parseInt(line); if (n < 0) yield null; byte[] b = in.readNBytes(n); in.read(); in.read(); yield new String(b, StandardCharsets.UTF_8); }
            case '*' -> { int n = Integer.parseInt(line); List<Object> a = new ArrayList<>(); for (int i=0;i<n;i++) a.add(readResp(in)); yield a; }
            default -> throw new IOException("RESP type " + (char)t);
        };
    }
    private String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream(); int c, prev=-1;
        while ((c=in.read())!=-1) { if (prev=='\r' && c=='\n') { byte[] x=b.toByteArray(); return new String(x,0,Math.max(0,x.length-1),StandardCharsets.UTF_8); } b.write(c); prev=c; }
        throw new EOFException();
    }

    private String randomNonce() { byte[] b = new byte[18]; random.nextBytes(b); return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
    private String shortNonce(String n) { return n == null ? "-" : n.substring(0, Math.min(8, n.length())); }
    private String channel() { return plugin.getConfig().getString("network-sync.channel", "premiumloginforce:v8:security"); }
    private String server() { return plugin.getConfig().getString("network-sync.server-name", "server"); }
    private boolean isLocalHost(String h) { if (h == null) return false; h=h.trim().toLowerCase(Locale.ROOT); return h.equals("127.0.0.1")||h.equals("localhost")||h.equals("::1")||h.equals("0:0:0:0:0:0:0:1"); }
    private String safe(String s) { if (s==null) return "unknown"; s=s.replace('\n',' ').replace('\r',' ').replace('|','/'); return s.substring(0,Math.min(180,s.length())); }
    private record Streams(InputStream in, OutputStream out) { Streams(Socket s) throws IOException { this(s.getInputStream(), s.getOutputStream()); } }
}
