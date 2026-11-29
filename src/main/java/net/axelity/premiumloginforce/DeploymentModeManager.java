package net.axelity.premiumloginforce;

import java.util.Locale;

/** Resolves standalone/network deployment without forcing Redis on single-server installs. */
public final class DeploymentModeManager {
    public enum Mode { STANDALONE, NETWORK }
    private final PremiumLoginForce plugin;
    private volatile Mode mode;

    public DeploymentModeManager(PremiumLoginForce plugin) { this.plugin = plugin; reload(); }

    public void reload() {
        String raw = plugin.getConfig().getString("deployment.mode", "AUTO");
        raw = raw == null ? "AUTO" : raw.trim().toUpperCase(Locale.ROOT);
        if (raw.equals("NETWORK")) mode = Mode.NETWORK;
        else if (raw.equals("STANDALONE")) mode = Mode.STANDALONE;
        else mode = plugin.getConfig().getBoolean("network-sync.enabled", false) ? Mode.NETWORK : Mode.STANDALONE;
    }

    public Mode mode() { return mode; }
    public boolean network() { return mode == Mode.NETWORK; }
    public String status() {
        NetworkSyncManager n = plugin.getNetworkSync();
        return "mode=" + mode + (network() ? ", redis=" + (n == null ? "INIT" : n.status()) : ", redis=NOT_REQUIRED");
    }
}
