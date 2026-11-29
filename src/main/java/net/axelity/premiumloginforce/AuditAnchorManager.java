package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;

/** Periodically exports the current audit-chain head to an optional off-host webhook. */
public final class AuditAnchorManager {
    private final PremiumLoginForce plugin;
    private final AuditLogger audit;
    private final WebhookNotifier notifier;
    private int taskId = -1;

    public AuditAnchorManager(PremiumLoginForce plugin, AuditLogger audit, WebhookNotifier notifier) {
        this.plugin = plugin; this.audit = audit; this.notifier = notifier;
    }

    public void start() {
        stop();
        if (!plugin.getConfig().getBoolean("audit.remote-anchor.enabled", false)) return;
        long minutes = Math.max(5L, plugin.getConfig().getLong("audit.remote-anchor.interval-minutes", 60L));
        taskId = Bukkit.getScheduler().scheduleSyncRepeatingTask(plugin, this::anchor, minutes*60L*20L, minutes*60L*20L);
    }
    public void stop() { if (taskId != -1) Bukkit.getScheduler().cancelTask(taskId); taskId=-1; }
    public void reload() { start(); }

    public void anchor() {
        String head = audit.currentHead();
        AuditLogger.Verification v = audit.verifyCurrentLog();
        String server = plugin.getConfig().getString("network-sync.server-name", "server");
        notifier.notify("AUDIT_ANCHOR", "server="+server+" version="+plugin.getDescription().getVersion()+" head="+head+" valid="+v.valid()+" entries="+v.entries());
        audit.log("AUDIT_ANCHOR_EMIT", "SYSTEM", "-", "head=" + (head.length()>16?head.substring(0,16):head) + " valid=" + v.valid());
    }
}
