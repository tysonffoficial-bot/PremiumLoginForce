package net.axelity.premiumloginforce;

import org.bukkit.ChatColor;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.file.YamlConfiguration;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class LanguageManager {
    public static final List<String> LANGUAGES = Arrays.asList(
            "es_ES", "en_US", "pt_BR", "fr_FR", "de_DE", "it_IT", "nl_NL", "pl_PL",
            "ru_RU", "uk_UA", "tr_TR", "cs_CZ", "sk_SK", "hu_HU", "ro_RO", "bg_BG",
            "sr_RS", "hr_HR", "sl_SI", "sv_SE", "no_NO", "da_DK", "fi_FI", "el_GR",
            "ar_SA", "he_IL", "hi_IN", "id_ID", "ms_MY", "th_TH", "vi_VN", "ja_JP",
            "ko_KR", "zh_CN", "zh_TW", "ca_ES"
    );

    private static final int SCHEMA = 8;
    private final PremiumLoginForce plugin;
    private YamlConfiguration current, fallback;
    private String currentCode;

    public LanguageManager(PremiumLoginForce plugin) { this.plugin = plugin; }

    public void initialize() {
        File dir = new File(plugin.getDataFolder(), "lang"); if (!dir.exists()) dir.mkdirs();
        for (String code : LANGUAGES) {
            File out = new File(dir, code + ".yml");
            try {
                if (!out.exists()) { plugin.saveResource("lang/" + code + ".yml", false); continue; }
                YamlConfiguration existing = YamlConfiguration.loadConfiguration(out);
                if (existing.getInt("meta.schema", 0) < SCHEMA) {
                    File backup = new File(dir, code + ".pre-8.0.bak.yml");
                    if (!backup.exists()) java.nio.file.Files.copy(out.toPath(), backup.toPath());
                    plugin.saveResource("lang/" + code + ".yml", true);
                    plugin.getLogger().info("Idioma " + code + " actualizado a schema v8 (backup creado).");
                }
            } catch (Exception e) { plugin.getLogger().warning("No se pudo actualizar idioma " + code + ": " + e.getMessage()); }
        }
        reload();
    }

    public void reload() {
        File dir = new File(plugin.getDataFolder(), "lang");
        fallback = YamlConfiguration.loadConfiguration(new File(dir, "en_US.yml"));
        currentCode = plugin.getConfig().getString("language", "es_ES");
        if (!LANGUAGES.contains(currentCode)) { plugin.getLogger().warning("Idioma desconocido '" + currentCode + "'. Usando en_US."); currentCode = "en_US"; }
        current = YamlConfiguration.loadConfiguration(new File(dir, currentCode + ".yml"));
    }

    public String getCurrentCode() { return currentCode; }
    public String raw(String key) {
        String override = plugin.getConfig().getString("messages.overrides." + key);
        if (override != null && !override.isEmpty()) return override;
        String value = current.getString(key); if (value != null) return value;
        String fallbackValue = fallback.getString(key);
        if (fallbackValue != null) return fallbackValue;
        String builtin = builtinV803(key);
        return builtin == null ? key : builtin;
    }
    public List<String> rawList(String key) {
        List<String> override = plugin.getConfig().getStringList("messages.overrides." + key); if (!override.isEmpty()) return override;
        List<String> value = current.getStringList(key); if (!value.isEmpty()) return value;
        return fallback.getStringList(key);
    }
    private String builtinV803(String key) {
        boolean es = "es_ES".equalsIgnoreCase(currentCode);
        return switch (key) {
            case "security.self-enrollment-hint" -> es ? "&ePrimero usa &f/login <contraseña>&e si aún no la validaste. Luego configura tu Google Authenticator con &f/2fa setup&e." : "&eUse &f/login <password>&e first if needed. Then configure Google Authenticator with &f/2fa setup&e.";
            case "security.self-enrollment-not-allowed" -> es ? "&cEl auto-registro de 2FA no está habilitado para tu cuenta/perfil." : "&cSelf-service 2FA enrollment is not enabled for your account/profile.";
            case "security.self-enrollment-already-active" -> es ? "&eTu cuenta ya tiene 2FA activo. Usa la gestión de recuperación en lugar de reemplazar el secreto." : "&eYour account already has active 2FA. Use recovery management instead of replacing the secret.";
            case "security.self-enrollment-login-first" -> es ? "&ePrimero valida tu contraseña con &f/login <contraseña>&e y luego ejecuta &f/2fa setup&e." : "&eValidate your password with &f/login <password>&e first, then run &f/2fa setup&e.";
            case "security.self-enrollment-failed" -> es ? "&cNo se pudo crear tu configuración privada de 2FA. Contacta a un administrador." : "&cCould not create your private 2FA enrollment. Contact an administrator.";
            case "security.self-enrollment-started" -> es ? "&aConfiguración privada de 2FA iniciada. Solo tú puedes ver el secreto de abajo." : "&aPrivate 2FA enrollment started. Only you can see the secret below.";
            case "security.self-enrollment-resumed" -> es ? "&eYa tenías una configuración 2FA pendiente. Se muestra el mismo secreto; no fue rotado." : "&eYou already had a pending 2FA setup. The same secret is shown again; it was not rotated.";
            case "security.self-enrollment-confirm" -> es ? "&7Añade la clave a Google Authenticator y confírmala con &f/2fa <código-de-6-dígitos>&7." : "&7Add the secret to Google Authenticator, then confirm with &f/2fa <6-digit-code>&7.";
            case "security.self-enrollment-cancelled" -> es ? "&aTu configuración 2FA pendiente fue cancelada. No se eliminó ningún 2FA activo." : "&aYour pending 2FA setup was cancelled. No active 2FA was removed.";
            case "security.self-enrollment-none" -> es ? "&eNo tienes una configuración 2FA pendiente para cancelar." : "&eYou do not have a pending 2FA setup to cancel.";
            case "security.self-enrollment-status" -> es ? "&7Estado de tu 2FA: &factivo=%active% &8• &fpendiente=%pending% &8• &fperfil=%profile%" : "&7Your 2FA status: &factive=%active% &8• &fpending=%pending% &8• &fprofile=%profile%";
            case "security.self-recovery-not-enrolled" -> es ? "&cNecesitas tener 2FA activo antes de administrar códigos de recuperación." : "&cYou need active 2FA before managing recovery codes.";
            case "security.self-recovery-login-required" -> es ? "&cDebes estar completamente autenticado y desbloqueado para regenerar recovery codes." : "&cYou must be fully authenticated and unlocked before regenerating recovery codes.";
            case "security.self-recovery-stepup" -> es ? "&eVerifica con &f/2fa <código>&e y luego ejecuta &f/2fa recovery&e otra vez." : "&eVerify with &f/2fa <code>&e, then run &f/2fa recovery&e again.";
            case "security.self-recovery-failed" -> es ? "&cNo se pudieron regenerar tus códigos de recuperación." : "&cCould not regenerate your recovery codes.";
            case "security.self-recovery-regenerated" -> es ? "&aNuevos códigos de recuperación privados generados. Los anteriores quedaron invalidados." : "&aNew private recovery codes generated. All previous codes are now invalid.";
            default -> null;
        };
    }

    public String prefix() { return plugin.getConfig().getString("messages.prefix", "&8[&bPremiumLoginForce&8] &r"); }
    public String format(String key, String... replacements) {
        String value = replace(raw(key), replacements); return color(prefix() + value);
    }
    public void send(CommandSender sender, String key, String... replacements) { sender.sendMessage(format(key, replacements)); }
    public void sendList(CommandSender sender, String key, String... replacements) {
        for (String line : new ArrayList<>(rawList(key))) sender.sendMessage(color(replace(line, replacements)));
    }
    private String replace(String value, String... replacements) {
        String out = value == null ? "" : value;
        for (int i = 0; i + 1 < replacements.length; i += 2) out = out.replace(replacements[i], replacements[i + 1] == null ? "" : replacements[i + 1]);
        return out;
    }
    public String color(String input) { return ChatColor.translateAlternateColorCodes('&', input == null ? "" : input); }
}
