package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.plugin.Plugin;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.UUID;

/** Reflection bridge specifically hardened for PremiumLogin 1.1 by oscarinusz. */
public final class PremiumLoginHook {
    private final PremiumLoginForce plugin;
    private Plugin premiumLogin;
    private Object authManager;
    private Method logoutMethod, loginMethod, isLoggedInMethod, isRegisteredMethod, saveDataMethod;
    private Field dataConfigField;
    private Method bcryptCheckpw, bcryptGensalt, bcryptHashpw;

    public PremiumLoginHook(PremiumLoginForce plugin) { this.plugin = plugin; }

    public boolean hook() {
        if (plugin.isStandaloneMode()) return plugin.getStandaloneAuth() != null;
        premiumLogin = Bukkit.getPluginManager().getPlugin("PremiumLogin");
        if (premiumLogin == null || !premiumLogin.isEnabled()) {
            plugin.getLogger().severe("PremiumLogin no esta instalado o no esta habilitado.");
            clear();
            return false;
        }
        try {
            authManager = findAuthManager(premiumLogin);
            if (authManager == null) throw new IllegalStateException("AuthManager no localizado");
            Class<?> authClass = authManager.getClass();
            logoutMethod = findMethod(authClass, "logout", Player.class);
            loginMethod = findMethod(authClass, "login", Player.class);
            isLoggedInMethod = findFirstMethod(authClass, new String[]{"isLoggedIn","isAuthenticated","isLogged"}, Player.class);
            isRegisteredMethod = findMethod(authClass, "isRegistered", Player.class);
            saveDataMethod = findMethod(authClass, "saveData");
            dataConfigField = findField(authClass, "dataConfig");

            Class<?> bcryptClass = Class.forName("com.tuservidor.securelogin.libs.jbcrypt.BCrypt", true,
                    premiumLogin.getClass().getClassLoader());
            bcryptCheckpw = bcryptClass.getMethod("checkpw", String.class, String.class);
            bcryptGensalt = bcryptClass.getMethod("gensalt");
            bcryptHashpw = bcryptClass.getMethod("hashpw", String.class, String.class);

            if (logoutMethod == null || loginMethod == null || isRegisteredMethod == null || dataConfigField == null) {
                throw new IllegalStateException("estructura AuthManager incompatible");
            }
            logoutMethod.setAccessible(true); loginMethod.setAccessible(true); isRegisteredMethod.setAccessible(true);
            dataConfigField.setAccessible(true);
            if (isLoggedInMethod != null) isLoggedInMethod.setAccessible(true);
            if (saveDataMethod != null) saveDataMethod.setAccessible(true);
            plugin.getLogger().info("Hook PremiumLogin OK: " + authClass.getName() + " [password-verify-only + login/logout + BCrypt IP]");
            return true;
        } catch (Throwable throwable) {
            plugin.getLogger().severe("Error conectando con PremiumLogin: " + throwable.getClass().getSimpleName() + ": " + throwable.getMessage());
            clear();
            return false;
        }
    }

    private void clear() {
        authManager = null; logoutMethod = null; loginMethod = null; isLoggedInMethod = null;
        isRegisteredMethod = null; saveDataMethod = null; dataConfigField = null;
        bcryptCheckpw = null; bcryptGensalt = null; bcryptHashpw = null;
    }

    private Object findAuthManager(Plugin target) throws IllegalAccessException {
        Class<?> current = target.getClass();
        while (current != null && current != Object.class) {
            for (Field field : current.getDeclaredFields()) {
                if (field.getType().getSimpleName().equals("AuthManager") || field.getName().equalsIgnoreCase("authManager")) {
                    field.setAccessible(true);
                    Object value = field.get(target);
                    if (value != null) return value;
                }
            }
            current = current.getSuperclass();
        }
        return null;
    }

    private Field findField(Class<?> type, String name) {
        for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
            try { return c.getDeclaredField(name); } catch (NoSuchFieldException ignored) {}
        }
        return null;
    }
    private Method findMethod(Class<?> type, String name, Class<?>... p) {
        for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
            try { return c.getDeclaredMethod(name, p); } catch (NoSuchMethodException ignored) {}
        }
        return null;
    }
    private Method findFirstMethod(Class<?> type, String[] names, Class<?>... p) {
        return Arrays.stream(names).map(n -> findMethod(type,n,p)).filter(m -> m != null).findFirst().orElse(null);
    }

    public boolean isReady() {
        if (plugin.isStandaloneMode()) return plugin.getStandaloneAuth() != null;
        return premiumLogin != null && premiumLogin.isEnabled() && authManager != null && loginMethod != null && logoutMethod != null;
    }
    private boolean ensureReady() { return isReady() || hook(); }

    public boolean forceLogout(Player player) {
        if (plugin.isStandaloneMode()) { plugin.getStandaloneAuth().logout(player); return true; }
        if (!ensureReady()) return false;
        try { logoutMethod.invoke(authManager, player); return true; }
        catch (Throwable t) { plugin.getLogger().severe("No se pudo cerrar sesion de " + player.getName() + ": " + t.getMessage()); return false; }
    }
    public boolean forceLogin(Player player) {
        // Admin/API login must never bypass a standalone password challenge.
        if (plugin.isStandaloneMode()) return false;
        if (!ensureReady()) return false;
        try { loginMethod.invoke(authManager, player); return true; }
        catch (Throwable t) { plugin.getLogger().severe("No se pudo autenticar a " + player.getName() + ": " + t.getMessage()); return false; }
    }

    /** Password check ONLY. It intentionally does not mark the player logged in and does not update their IP. */
    public PasswordResult verifyPasswordOnly(Player player, String password) {
        // Standalone credentials are processed asynchronously by StandaloneAuthManager.
        if (plugin.isStandaloneMode()) return PasswordResult.ERROR;
        if (!ensureReady()) return PasswordResult.ERROR;
        try {
            String hash = getConfigString("players." + player.getUniqueId() + ".password");
            if (hash == null || hash.isBlank()) return PasswordResult.NOT_REGISTERED;
            Object result = bcryptCheckpw.invoke(null, password, hash);
            return result instanceof Boolean valid && valid ? PasswordResult.SUCCESS : PasswordResult.WRONG_PASSWORD;
        } catch (Throwable t) {
            plugin.getLogger().severe("No se pudo validar contraseña de " + player.getName() + ": " + t.getMessage());
            return PasswordResult.ERROR;
        }
    }


    /** True if PremiumLogin has a BCrypt password hash for this UUID. */
    public boolean hasRegisteredPassword(UUID uuid) {
        if (plugin.isStandaloneMode()) return plugin.getStandaloneAuth().hasAccount(uuid);
        if (!ensureReady() || uuid == null) return false;
        try {
            String hash = getConfigString("players." + uuid + ".password");
            return hash != null && !hash.isBlank();
        } catch (Throwable t) {
            plugin.getLogger().warning("No se pudo consultar registro PremiumLogin para " + uuid + ": " + t.getMessage());
            return false;
        }
    }

    /**
     * Replaces a credential without ever exposing the previous password/hash.
     * The new password is BCrypt-hashed using PremiumLogin's own bundled BCrypt.
     */
    public boolean setPassword(UUID uuid, String newPassword) {
        // Never permit synchronous admin credential resets in standalone mode.
        if (plugin.isStandaloneMode()) return false;
        if (!ensureReady() || uuid == null || newPassword == null) return false;
        try {
            String salt = String.valueOf(bcryptGensalt.invoke(null));
            String hash = String.valueOf(bcryptHashpw.invoke(null, newPassword, salt));
            setConfigValue("players." + uuid + ".password", hash);
            saveData();
            return true;
        } catch (Throwable t) {
            plugin.getLogger().severe("No se pudo reemplazar password PremiumLogin para " + uuid + ": " + t.getMessage());
            return false;
        }
    }

    /**
     * Internal non-reversible revision token used only to detect a successful
     * self-service password change. It never returns the BCrypt hash itself.
     */
    public String passwordFingerprint(UUID uuid) {
        if (plugin.isStandaloneMode()) return null;
        if (!ensureReady() || uuid == null) return null;
        try {
            String hash = getConfigString("players." + uuid + ".password");
            if (hash == null || hash.isBlank()) return null;
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] out = digest.digest(hash.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(out.length * 2);
            for (byte b : out) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Throwable t) {
            return null;
        }
    }

    public Boolean isCurrentIpRecognized(Player player) {
        if (plugin.isStandaloneMode()) return false;
        if (!ensureReady()) return null;
        try {
            String savedHash = getConfigString("players." + player.getUniqueId() + ".ip");
            String ip = currentIp(player);
            if (savedHash == null || savedHash.isBlank() || ip == null) return false;
            Object result = bcryptCheckpw.invoke(null, ip, savedHash);
            return result instanceof Boolean b ? b : false;
        } catch (Throwable t) {
            plugin.getLogger().warning("No se pudo comparar IP PremiumLogin de " + player.getName() + ": " + t.getMessage());
            return null;
        }
    }

    public boolean registerCurrentIp(Player player) {
        if (plugin.isStandaloneMode()) return false;
        if (!ensureReady()) return false;
        try {
            String ip = currentIp(player);
            if (ip == null) return false;
            String salt = String.valueOf(bcryptGensalt.invoke(null));
            String hash = String.valueOf(bcryptHashpw.invoke(null, ip, salt));
            setConfigValue("players." + player.getUniqueId() + ".ip", hash);
            saveData();
            return true;
        } catch (Throwable t) {
            plugin.getLogger().severe("No se pudo registrar IP de " + player.getName() + ": " + t.getMessage());
            return false;
        }
    }

    /** Invalidates PremiumLogin's remembered IP even for an offline player. */
    public boolean invalidateSavedIp(UUID uuid) {
        if (plugin.isStandaloneMode()) return true;
        if (!ensureReady()) return false;
        try {
            setConfigValue("players." + uuid + ".ip", null);
            saveData();
            return true;
        } catch (Throwable t) {
            plugin.getLogger().warning("No se pudo invalidar IP PremiumLogin para " + uuid + ": " + t.getMessage());
            return false;
        }
    }

    public Boolean isLoggedIn(Player player) {
        if (plugin.isStandaloneMode()) return plugin.getStandaloneAuth().isAuthenticated(player);
        if (!ensureReady() || isLoggedInMethod == null) return null;
        try { Object r = isLoggedInMethod.invoke(authManager, player); return r instanceof Boolean b ? b : null; }
        catch (Throwable ignored) { return null; }
    }
    public Boolean isRegistered(Player player) {
        if (plugin.isStandaloneMode()) return plugin.getStandaloneAuth().hasAccount(player.getUniqueId());
        if (!ensureReady() || isRegisteredMethod == null) return null;
        try { Object r = isRegisteredMethod.invoke(authManager, player); return r instanceof Boolean b ? b : null; }
        catch (Throwable ignored) { return null; }
    }

    private void saveData() throws Exception { if (saveDataMethod != null) saveDataMethod.invoke(authManager); }
    private Object getDataConfig() throws Exception { return dataConfigField == null ? null : dataConfigField.get(authManager); }
    private String getConfigString(String path) throws Exception {
        Object c = getDataConfig(); if (c == null) return null;
        Object r = c.getClass().getMethod("getString", String.class).invoke(c, path);
        return r == null ? null : String.valueOf(r);
    }
    private void setConfigValue(String path, Object value) throws Exception {
        Object c = getDataConfig(); if (c == null) throw new IllegalStateException("dataConfig=null");
        c.getClass().getMethod("set", String.class, Object.class).invoke(c, path, value);
    }
    private String currentIp(Player player) {
        InetSocketAddress a = player.getAddress(); if (a == null) return null;
        InetAddress inet = a.getAddress(); return inet != null ? inet.getHostAddress() : a.getHostString();
    }

    public String diagnostics() {
        if (plugin.isStandaloneMode()) return "provider=standalone ready=" + isReady();
        return "ready=" + isReady() + ", plugin=" + (premiumLogin != null) + ", authManager=" + (authManager != null)
                + ", bcrypt=" + (bcryptCheckpw != null) + ", statusMethod=" + (isLoggedInMethod != null);
    }

    public enum PasswordResult { SUCCESS, WRONG_PASSWORD, NOT_REGISTERED, ERROR }
}
