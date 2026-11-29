package net.axelity.premiumloginforce;

import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryDragEvent;
import org.bukkit.event.player.*;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

public final class SecurityListener implements Listener {
    private final PremiumLoginForce plugin;
    private final OpSecurityManager security;
    private final LanguageManager lang;
    private final Map<UUID, Long> warningCooldown = new HashMap<>();

    public SecurityListener(PremiumLoginForce plugin, OpSecurityManager security, LanguageManager lang) {
        this.plugin = plugin; this.security = security; this.lang = lang;
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onJoin(PlayerJoinEvent e) { security.scheduleChallenge(e.getPlayer()); }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onQuit(PlayerQuitEvent e) { security.clearSession(e.getPlayer()); warningCooldown.remove(e.getPlayer().getUniqueId()); }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onMove(PlayerMoveEvent e) {
        if (blocked(e.getPlayer(), "movement")) { e.setCancelled(true); warn(e.getPlayer()); }
    }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onTeleport(PlayerTeleportEvent e) {
        if (blocked(e.getPlayer(), "movement")) { e.setCancelled(true); warn(e.getPlayer()); }
    }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onInteract(PlayerInteractEvent e) {
        if (blocked(e.getPlayer(), "interact")) { e.setCancelled(true); warn(e.getPlayer()); }
    }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onInteractEntity(PlayerInteractEntityEvent e) {
        if (blocked(e.getPlayer(), "interact")) { e.setCancelled(true); warn(e.getPlayer()); }
    }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onBreak(BlockBreakEvent e) { if (security.isLocked(e.getPlayer())) { e.setCancelled(true); warn(e.getPlayer()); } }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onPlace(BlockPlaceEvent e) { if (security.isLocked(e.getPlayer())) { e.setCancelled(true); warn(e.getPlayer()); } }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onDrop(PlayerDropItemEvent e) { if (security.isLocked(e.getPlayer())) { e.setCancelled(true); warn(e.getPlayer()); } }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onPickup(EntityPickupItemEvent e) {
        if (e.getEntity() instanceof Player p && security.isLocked(p)) { e.setCancelled(true); warn(p); }
    }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onDamage(EntityDamageEvent e) { if (e.getEntity() instanceof Player p && security.isLocked(p)) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onDamageOthers(EntityDamageByEntityEvent e) {
        if (e.getDamager() instanceof Player p && security.isLocked(p)) { e.setCancelled(true); warn(p); }
    }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onInventory(InventoryClickEvent e) {
        if (e.getWhoClicked() instanceof Player p && security.isLocked(p)) { e.setCancelled(true); warn(p); }
    }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onInventoryDrag(InventoryDragEvent e) {
        if (e.getWhoClicked() instanceof Player p && security.isLocked(p)) { e.setCancelled(true); warn(p); }
    }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onHeld(PlayerItemHeldEvent e) { if (security.isLocked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onSwap(PlayerSwapHandItemsEvent e) { if (security.isLocked(e.getPlayer())) e.setCancelled(true); }
    @EventHandler(priority = EventPriority.HIGHEST)
    public void onConsume(PlayerItemConsumeEvent e) { if (security.isLocked(e.getPlayer())) e.setCancelled(true); }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onChat(AsyncPlayerChatEvent e) {
        if (security.isLocked(e.getPlayer()) && plugin.getConfig().getBoolean("security.op-protection.restrictions.chat", true)) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onCommand(PlayerCommandPreprocessEvent e) {
        Player player = e.getPlayer();
        String message = e.getMessage().trim().toLowerCase(Locale.ROOT);

        boolean login = message.equals("/login") || message.startsWith("/login ");
        boolean secondFactor = message.equals("/2fa") || message.startsWith("/2fa ")
                || message.equals("/twofactor") || message.startsWith("/twofactor ") || message.equals("/plf2fa") || message.startsWith("/plf2fa ") || message.equals("/premiumloginforce:2fa") || message.startsWith("/premiumloginforce:2fa ");

        /*
         * PremiumLogin 1.1's PlayerRestrictionListener cancels every command except
         * /login and /register while its AuthManager reports logged-out. PLF purposely
         * keeps protected accounts logged-out until the second factor is complete.
         * Therefore, during an active PLF challenge we must explicitly revive ONLY the
         * second-factor command after PremiumLogin has cancelled it.
         */
        if (security.requiresCredentialChallenge(player)) {
            if (secondFactor) {
                e.setCancelled(false);
                return;
            }
            // /login is handled by PremiumLoginLoginInterceptor. PremiumLogin's own
            // CommandFilter may intentionally keep this preprocess event cancelled after
            // manually dispatching the command, so never un-cancel it here (would execute twice).
            if (login) return;
        }

        if (!security.isLocked(player)) return;

        // Enrollment can also use /2fa while a security lock is active.
        if (secondFactor) {
            e.setCancelled(false);
            return;
        }
        if (login) return;

        e.setCancelled(true);
        warn(player);
    }

    private boolean blocked(Player player, String key) {
        return security.isLocked(player) && plugin.getConfig().getBoolean("security.op-protection.restrictions." + key, true);
    }

    private void warn(Player player) {
        long now = System.currentTimeMillis();
        long last = warningCooldown.getOrDefault(player.getUniqueId(), 0L);
        if (now - last < 1400L) return;
        warningCooldown.put(player.getUniqueId(), now);
        lang.send(player, "security.blocked");
    }
}
