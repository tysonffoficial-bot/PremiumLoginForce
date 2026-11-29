package net.axelity.premiumloginforce;

import org.bukkit.configuration.file.YamlConfiguration;

import java.io.File;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CompletableFuture;

/** Optional outbound webhook notifications for high-value security events. */
public final class WebhookNotifier {
    private final PremiumLoginForce plugin;
    private final AuditLogger audit;
    private final CryptoUtil crypto;
    private final File file;
    private volatile YamlConfiguration config;
    private final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    public WebhookNotifier(PremiumLoginForce plugin, AuditLogger audit, CryptoUtil crypto) {
        this.plugin = plugin; this.audit = audit; this.crypto = crypto; this.file = new File(plugin.getDataFolder(), "notifications.yml");
    }

    public void initialize() {
        if (!file.isFile()) plugin.saveResource("notifications.yml", false);
        reload(); migratePlainWebhook();
    }
    public void reload() { config = YamlConfiguration.loadConfiguration(file); migratePlainWebhook(); }

    private synchronized void migratePlainWebhook() {
        if (config == null) return;
        String plain = config.getString("webhook.url", "");
        String encrypted = config.getString("webhook.url-encrypted", "");
        if (plain == null || plain.isBlank() || (encrypted != null && !encrypted.isBlank())) return;
        config.set("webhook.url-encrypted", crypto.encrypt(plain.trim()));
        config.set("webhook.url", "");
        try { config.save(file); audit.log("WEBHOOK_SECRET_MIGRATED", "SYSTEM", "-", "encrypted=true"); }
        catch (Exception e) { plugin.getLogger().warning("No se pudo cifrar webhook URL: " + e.getMessage()); }
    }
    public boolean enabled() { return config != null && config.getBoolean("webhook.enabled", false); }

    public void notify(String event, String message) {
        YamlConfiguration c = config;
        if (c == null || !c.getBoolean("webhook.enabled", false)) return;
        Set<String> events = new java.util.HashSet<>(c.getStringList("webhook.events"));
        if (!events.isEmpty() && !events.contains("*") && !events.contains(event)) return;
        String url = crypto.decrypt(c.getString("webhook.url-encrypted", ""));
        if (url == null || url.isBlank()) url = c.getString("webhook.url", "");
        if (url == null || url.isBlank() || !(url.startsWith("https://") || (url.startsWith("http://127.0.0.1") && c.getBoolean("webhook.allow-local-http", false)))) return;
        String username = c.getString("webhook.username", "PremiumLoginForce Security");
        String content = "[" + event + "] " + (message == null ? "" : message);
        int max = Math.max(200, Math.min(1900, c.getInt("webhook.max-message-length", 1800)));
        if (content.length() > max) content = content.substring(0, max);
        String payload = "{\"username\":\"" + json(username) + "\",\"content\":\"" + json(content) + "\"}";
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(Math.max(2, Math.min(15, c.getInt("webhook.timeout-seconds", 5)))))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8)).build();
            CompletableFuture.runAsync(() -> {
                try {
                    HttpResponse<Void> response = client.send(request, HttpResponse.BodyHandlers.discarding());
                    if (response.statusCode() < 200 || response.statusCode() >= 300)
                        audit.log("WEBHOOK_FAIL", "SYSTEM", "-", "event=" + event + " status=" + response.statusCode());
                } catch (Exception ex) {
                    audit.log("WEBHOOK_FAIL", "SYSTEM", "-", "event=" + event + " error=" + safe(ex.getMessage()));
                }
            });
        } catch (Exception ex) {
            audit.log("WEBHOOK_CONFIG_ERROR", "SYSTEM", "-", "event=" + event + " error=" + safe(ex.getMessage()));
        }
    }

    private String json(String s) { return (s == null ? "" : s).replace("\\","\\\\").replace("\"","\\\"").replace("\n","\\n").replace("\r",""); }
    private String safe(String s) { if (s == null) return "unknown"; s=s.replace('\n',' ').replace('\r',' '); return s.substring(0, Math.min(240, s.length())); }
}
