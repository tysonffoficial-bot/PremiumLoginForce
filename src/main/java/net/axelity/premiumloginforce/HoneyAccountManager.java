package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;
import java.util.*;

/** Canary/honey accounts that should never legitimately log in. */
public final class HoneyAccountManager implements Listener {
    private final PremiumLoginForce plugin; private final AuditLogger audit;
    public HoneyAccountManager(PremiumLoginForce p,AuditLogger a){plugin=p;audit=a;}
    @EventHandler(priority=EventPriority.HIGHEST)
    public void onJoin(PlayerJoinEvent e){Player p=e.getPlayer();if(!enabled()||!isHoney(p.getName()))return;audit.log("HONEY_ACCOUNT_TRIGGER","SYSTEM",p.getName(),"critical=true ip="+plugin.getSecurityManager().maskIp(plugin.getSecurityManager().currentIp(p)));if(plugin.getIncidentResponse()!=null)plugin.getIncidentResponse().open("HONEY_ACCOUNT_LOGIN",IncidentResponseManager.Severity.CRITICAL,p.getName(),"SYSTEM","Canary account login attempt",Map.of());if(plugin.getTimeline()!=null)plugin.getTimeline().record(p.getUniqueId(),p.getName(),"HONEY_ACCOUNT_TRIGGER","login-attempt");if(plugin.getPlaybooks()!=null)plugin.getPlaybooks().trigger("HONEY_ACCOUNT",p,"login-attempt");plugin.getPremiumLoginHook().forceLogout(p);plugin.getSecurityManager().invalidate(p);Bukkit.getScheduler().runTaskLater(plugin,()->{if(p.isOnline())p.kickPlayer(org.bukkit.ChatColor.translateAlternateColorCodes('&',plugin.getConfig().getString("zero-trust.honey-accounts.kick-message","&cAccess denied.")));},1L);}
    public boolean isHoney(String name){for(String x:plugin.getConfig().getStringList("zero-trust.honey-accounts.accounts"))if(x.equalsIgnoreCase(name))return true;return false;}
    private boolean enabled(){return plugin.getConfig().getBoolean("zero-trust.honey-accounts.enabled",false);}
}
