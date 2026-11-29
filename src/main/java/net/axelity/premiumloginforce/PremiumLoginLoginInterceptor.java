package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.PluginCommand;
import org.bukkit.entity.Player;

/**
 * Wraps PremiumLogin 1.1's /login executor. During a PLF credential challenge
 * the password is checked without invoking PremiumLogin's login(Player,password),
 * because that method both marks the player authenticated and overwrites the saved IP.
 * The real PremiumLogin session is opened only after PLF accepts the required 2FA.
 */
public final class PremiumLoginLoginInterceptor implements CommandExecutor {
    private final PremiumLoginForce plugin;
    private final OpSecurityManager security;
    private final LanguageManager lang;
    private final AuditLogger audit;
    private PluginCommand loginCommand;
    private CommandExecutor delegate;
    private boolean installed;

    public PremiumLoginLoginInterceptor(PremiumLoginForce plugin, OpSecurityManager security,
                                        LanguageManager lang, AuditLogger audit) {
        this.plugin = plugin;
        this.security = security;
        this.lang = lang;
        this.audit = audit;
    }

    public boolean install() {
        try {
            PluginCommand cmd = Bukkit.getPluginCommand("login");
            if (cmd == null) {
                plugin.getLogger().severe("PremiumLogin /login no existe en el command map.");
                return false;
            }
            CommandExecutor current = cmd.getExecutor();
            if (current == null) {
                plugin.getLogger().severe("PremiumLogin /login no tiene CommandExecutor.");
                return false;
            }
            if (current == this) return true;
            this.loginCommand = cmd;
            this.delegate = current;
            cmd.setExecutor(this);
            installed = true;
            plugin.getLogger().info("PremiumLogin /login secure bridge: READY [verify-only -> 2FA -> real login]");
            return true;
        } catch (Throwable t) {
            plugin.getLogger().severe("No se pudo instalar PremiumLogin /login secure bridge: " + t.getClass().getSimpleName() + ": " + t.getMessage());
            return false;
        }
    }

    public void restore() {
        if (!installed || loginCommand == null || delegate == null) return;
        try {
            if (loginCommand.getExecutor() == this) loginCommand.setExecutor(delegate);
        } catch (Throwable ignored) {}
        installed = false;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!(sender instanceof Player player) || !security.requiresCredentialChallenge(player)) {
            return delegate != null && delegate.onCommand(sender, command, label, args);
        }

        // A session-only TOTP profile may not require the password step. In that case
        // /login is unnecessary; keep PremiumLogin logged out and guide the user to 2FA.
        if (!security.requiresPasswordForCurrentChallenge(player)) {
            lang.sendList(player, "security.session-2fa-lines");
            return true;
        }

        if (args.length != 1 || args[0] == null || args[0].isBlank()) {
            lang.send(player, "security.new-ip-login-usage");
            return true;
        }

        PremiumLoginHook.PasswordResult result = security.validatePasswordForChallenge(player, args[0]);
        switch (result) {
            case SUCCESS -> security.passwordAcceptedForChallenge(player);
            case WRONG_PASSWORD -> {
                lang.send(player, "security.new-ip-wrong-password");
                audit.log("PASSWORD_STEP_FAILURE", player.getName(), player.getName(), "challenge=true reason=wrong-password");
            }
            case NOT_REGISTERED -> lang.send(player, "security.new-ip-not-registered");
            case ERROR -> lang.send(player, "general.premiumlogin-unavailable");
        }
        return true;
    }
}
