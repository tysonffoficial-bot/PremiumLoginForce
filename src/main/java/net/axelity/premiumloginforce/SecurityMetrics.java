package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.entity.Player;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/** Main-thread snapshot cache consumed safely by the optional web console. */
public final class SecurityMetrics {
    private final PremiumLoginForce plugin;
    private final OpSecurityManager security;
    private final RiskEngine risk;
    private final StorageManager storage;
    private final AtomicReference<Snapshot> snapshot = new AtomicReference<>(new Snapshot(Instant.now().toEpochMilli(), false, "YAML", false, 0, 0, List.of()));
    private int taskId = -1;

    public SecurityMetrics(PremiumLoginForce plugin, OpSecurityManager security, RiskEngine risk, StorageManager storage) {
        this.plugin = plugin;
        this.security = security;
        this.risk = risk;
        this.storage = storage;
    }

    public void start() {
        stop();
        taskId = Bukkit.getScheduler().scheduleSyncRepeatingTask(plugin, this::capture, 1L, 20L);
    }

    public void stop() {
        if (taskId != -1) Bukkit.getScheduler().cancelTask(taskId);
        taskId = -1;
    }

    private void capture() {
        List<PlayerRow> rows = new ArrayList<>();
        int protectedCount = 0;
        int locked = 0;
        for (Player p : Bukkit.getOnlinePlayers()) {
            if (!security.shouldProtect(p)) continue;
            protectedCount++;
            if (security.isLocked(p)) locked++;
            RiskEngine.Assessment a = risk.assess(p);
            rows.add(new PlayerRow(p.getName(), security.maskIp(security.currentIp(p)), security.isLocked(p),
                    security.requiresNewIpChallenge(p), security.hasTotp(p.getUniqueId()), a.score(), a.level()));
        }
        snapshot.set(new Snapshot(System.currentTimeMillis(), security.isLockdown(), storage.mode().name(), storage.isReady(), protectedCount, locked, List.copyOf(rows)));
    }

    public Snapshot get() { return snapshot.get(); }

    public record PlayerRow(String name, String ip, boolean locked, boolean newIp, boolean twoFactor, int risk, String riskLevel) {}
    public record Snapshot(long timestamp, boolean lockdown, String storageMode, boolean storageReady,
                           int protectedOnline, int lockedOnline, List<PlayerRow> players) {}
}
