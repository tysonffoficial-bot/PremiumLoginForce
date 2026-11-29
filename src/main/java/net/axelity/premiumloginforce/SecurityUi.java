package net.axelity.premiumloginforce;

import org.bukkit.entity.Player;

/** Cosmetic layer for titles and sounds. All effects are optional/configurable. */
public final class SecurityUi {
    private final PremiumLoginForce plugin;
    private final LanguageManager lang;

    public SecurityUi(PremiumLoginForce plugin, LanguageManager lang) {
        this.plugin = plugin;
        this.lang = lang;
    }

    public void newIp(Player player, String ip) {
        title(player, "ui.new-ip-title", "ui.new-ip-subtitle", "%ip%", ip);
        sound(player, "ui.sounds.new-ip", "block.note_block.pling", 0.8f, 0.65f);
    }

    public void passwordAccepted(Player player) {
        title(player, "ui.password-ok-title", "ui.password-ok-subtitle");
        sound(player, "ui.sounds.password-ok", "block.note_block.harp", 0.8f, 1.25f);
    }

    public void success(Player player) {
        title(player, "ui.success-title", "ui.success-subtitle");
        sound(player, "ui.sounds.success", "entity.player.levelup", 0.85f, 1.15f);
    }

    public void denied(Player player) {
        title(player, "ui.denied-title", "ui.denied-subtitle");
        sound(player, "ui.sounds.denied", "block.anvil.land", 0.65f, 0.8f);
    }

    private void title(Player player, String titleKey, String subtitleKey, String... replacements) {
        if (!plugin.getConfig().getBoolean("ui.titles.enabled", true)) return;
        String title = replace(lang.raw(titleKey), replacements);
        String subtitle = replace(lang.raw(subtitleKey), replacements);
        int fadeIn = Math.max(0, plugin.getConfig().getInt("ui.titles.fade-in", 8));
        int stay = Math.max(10, plugin.getConfig().getInt("ui.titles.stay", 45));
        int fadeOut = Math.max(0, plugin.getConfig().getInt("ui.titles.fade-out", 12));
        try { player.sendTitle(lang.color(title), lang.color(subtitle), fadeIn, stay, fadeOut); }
        catch (Throwable ignored) {}
    }

    private void sound(Player player, String path, String fallback, float volume, float pitch) {
        if (!plugin.getConfig().getBoolean("ui.sounds.enabled", true)) return;
        String sound = plugin.getConfig().getString(path, fallback);
        if (sound == null || sound.isBlank()) return;
        try { player.playSound(player.getLocation(), sound, volume, pitch); }
        catch (Throwable ignored) {}
    }

    private String replace(String value, String... replacements) {
        String out = value == null ? "" : value;
        for (int i = 0; i + 1 < replacements.length; i += 2) out = out.replace(replacements[i], replacements[i + 1]);
        return out;
    }
}
