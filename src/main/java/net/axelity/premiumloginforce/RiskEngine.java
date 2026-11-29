package net.axelity.premiumloginforce;

import org.bukkit.entity.Player;

import java.util.ArrayList;
import java.util.List;

/** Lightweight explainable risk scoring for protected sessions. */
public final class RiskEngine {
    private final PremiumLoginForce plugin;
    private final OpSecurityManager security;
    private final PremiumLoginHook hook;

    public RiskEngine(PremiumLoginForce plugin, OpSecurityManager security, PremiumLoginHook hook) {
        this.plugin = plugin;
        this.security = security;
        this.hook = hook;
    }

    public Assessment assess(Player player) {
        int score = 0;
        List<String> factors = new ArrayList<>();
        if (!security.shouldProtect(player)) return new Assessment(0, "LOW", List.of("Cuenta no protegida"));

        if (security.isLockdown()) { score += weight("lockdown", 20); factors.add("Lockdown global activo"); }
        if (security.requiresNewIpChallenge(player)) { score += weight("new-ip", 45); factors.add("IP nueva sin aprobar"); }
        if (security.isLocked(player)) { score += weight("locked", 20); factors.add("Sesión bloqueada"); }
        if (!security.hasTotp(player.getUniqueId())) { score += weight("missing-2fa", 25); factors.add("2FA no configurado"); }
        Boolean logged = hook.isLoggedIn(player);
        if (logged == null) { score += weight("hook-unknown", 15); factors.add("Estado PremiumLogin desconocido"); }
        else if (!logged && !security.requiresNewIpChallenge(player)) { score += weight("logged-out", 10); factors.add("PremiumLogin no autenticado"); }
        if (security.isTrustedIp(player.getUniqueId(), security.currentIp(player))) {
            score -= weight("trusted-ip-discount", 15); factors.add("IP recordada (-riesgo)");
        }
        TrustedDeviceManager devices = plugin.getTrustedDevices();
        if (devices != null && devices.enabled() && !devices.isTrusted(player)) {
            int w = plugin.getSecurityProfiles() == null ? 10 : plugin.getSecurityProfiles().resolve(player).deviceSignalWeight();
            score += Math.max(0, w); factors.add("Señal de dispositivo no reconocida");
        } else if (devices != null && devices.enabled()) {
            score -= 5; factors.add("Señal de dispositivo confiable (-riesgo)");
        }
        if (plugin.getSecurityProfiles() != null && plugin.getSecurityProfiles().isCritical(player)) {
            score += 5; factors.add("Cuenta crítica (umbral reforzado)");
        }
        if (plugin.getApprovalManager() != null && plugin.getApprovalManager().get(player.getUniqueId()) != null) {
            score += 20; factors.add("Aprobación administrativa pendiente");
        }
        if (plugin.getAccountFreeze() != null && plugin.getAccountFreeze().isFrozen(player.getUniqueId())) {
            score += 100; factors.add("Cuenta congelada");
        }
        if (plugin.getGeoRisk() != null) {
            int geo = plugin.getGeoRisk().riskBoost(player);
            if (geo > 0) { score += geo; factors.add("Impossible-travel / geo anomaly +" + geo); }
        }
        if (plugin.getSecurityProfiles() != null && plugin.getSecurityProfiles().isCritical(player)
                && plugin.getConfig().getBoolean("zero-trust.passkeys.risk-if-missing-on-critical", false)
                && plugin.getPasskeys() != null && plugin.getPasskeys().count(player.getUniqueId()) == 0) {
            int w = plugin.getConfig().getInt("zero-trust.passkeys.missing-risk", 15); score += w; factors.add("Cuenta crítica sin Passkey +" + w);
        }
        if (Boolean.TRUE.equals(logged) && !security.isLocked(player)) {
            score -= weight("healthy-session-discount", 10); factors.add("Sesión autenticada y desbloqueada (-riesgo)");
        }
        score = Math.max(0, Math.min(100, score));
        String level = score >= 80 ? "CRITICAL" : score >= 55 ? "HIGH" : score >= 30 ? "MEDIUM" : "LOW";
        return new Assessment(score, level, List.copyOf(factors));
    }

    private int weight(String key, int fallback) {
        return plugin.getConfig().getInt("security.risk-engine.weights." + key, fallback);
    }

    public record Assessment(int score, String level, List<String> factors) {}
}
