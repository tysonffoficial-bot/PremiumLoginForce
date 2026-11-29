package net.axelity.premiumloginforce;

import net.axelity.premiumloginforce.api.events.SecureAuthenticationEvent;
import net.axelity.premiumloginforce.api.events.StepUpGrantedEvent;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/** Requires a fresh second factor before configured sensitive commands. */
public final class StepUpAuthManager implements Listener {
    private final PremiumLoginForce plugin; private final OpSecurityManager security; private final AuditLogger audit;
    private final Map<UUID,Long> verifiedUntil=new ConcurrentHashMap<>(); private final Map<UUID,String> pendingCommand=new ConcurrentHashMap<>();
    private final Map<UUID,String> pendingAction=new ConcurrentHashMap<>();
    public StepUpAuthManager(PremiumLoginForce p,OpSecurityManager s,AuditLogger a){plugin=p;security=s;audit=a;}
    public boolean enabled(){return plugin.getConfig().getBoolean("zero-trust.step-up.enabled",true);}
    public boolean isSatisfied(Player p){if(plugin.getBreakGlass()!=null&&plugin.getBreakGlass().active(p))return true;Long u=verifiedUntil.get(p.getUniqueId());return u!=null&&u>System.currentTimeMillis();}
    public long remaining(Player p){Long u=verifiedUntil.get(p.getUniqueId());return u==null?0:Math.max(0,(u-System.currentTimeMillis())/1000L);}
    public void grant(Player p,String method){long sec=Math.max(15,plugin.getConfig().getLong("zero-trust.step-up.grace-seconds",120));long expires=System.currentTimeMillis()+sec*1000L;verifiedUntil.put(p.getUniqueId(),expires);audit.log("STEP_UP_GRANTED",p.getName(),p.getName(),"method="+method+" grace="+sec);Bukkit.getPluginManager().callEvent(new StepUpGrantedEvent(p,method,expires));if(plugin.getTimeline()!=null)plugin.getTimeline().record(p.getUniqueId(),p.getName(),"STEP_UP_GRANTED","method="+method+" grace="+sec+"s");String action=pendingAction.remove(p.getUniqueId());if("ELEVATE".equals(action))grantElevationMessage(p);String cmd=pendingCommand.remove(p.getUniqueId());if(cmd!=null&&plugin.getConfig().getBoolean("zero-trust.step-up.execute-pending-command",true)){Bukkit.getScheduler().runTask(plugin,()->{if(p.isOnline())p.performCommand(cmd.startsWith("/")?cmd.substring(1):cmd);});}}
    private void grantElevationMessage(Player p){p.sendMessage(color("&b&lPremiumLoginForce &8» &aPrivilegios elevados verificados por 2FA durante &f"+remaining(p)+"s&a."));}
    public void requestElevation(Player p){if(isSatisfied(p)){grantElevationMessage(p);return;}pendingAction.put(p.getUniqueId(),"ELEVATE");p.sendMessage(color("&b&lPremiumLoginForce &8» &eConfirma tu identidad con &f/2fa <codigo>&e para elevar privilegios."));}
    public OpSecurityManager.StepUpResult verify(Player p,String code){OpSecurityManager.StepUpResult r=security.verifyStepUp(p,code);if(r==OpSecurityManager.StepUpResult.SUCCESS)grant(p,"TOTP");else if(r==OpSecurityManager.StepUpResult.INVALID&&plugin.getPlaybooks()!=null)plugin.getPlaybooks().trigger("STEPUP_FAILURE",p,"invalid-totp");return r;}
    public void grantExternal(Player p,String method){grant(p,method);}
    public void revoke(UUID u){verifiedUntil.remove(u);pendingCommand.remove(u);pendingAction.remove(u);}
    public boolean hasPending(Player p){return pendingCommand.containsKey(p.getUniqueId())||pendingAction.containsKey(p.getUniqueId());}
    /** Public policy query used by GUI/API surfaces so sensitive actions cannot bypass command step-up. */
    public boolean appliesTo(Player p){return p!=null&&applies(p);}
    public void requestVerification(Player p,String context){
        if(p==null||isSatisfied(p))return;
        String c=context==null?"security-action":context.replace('\n',' ').replace('\r',' ');
        audit.log("STEP_UP_REQUIRED",p.getName(),p.getName(),"context="+c);
        if(plugin.getTimeline()!=null)plugin.getTimeline().record(p.getUniqueId(),p.getName(),"STEP_UP_REQUIRED","context="+c);
        p.sendMessage(color(plugin.getConfig().getString("zero-trust.step-up.message","&b&lPremiumLoginForce &8» &eAcción sensible. Confirma con &f/2fa <codigo>&e.")));
    }
    @EventHandler public void onSecureAuth(SecureAuthenticationEvent e){if(plugin.getConfig().getBoolean("zero-trust.step-up.session-auth-counts-as-step-up",true))grant(e.getPlayer(),e.getMethod());}
    @EventHandler(priority=EventPriority.HIGH, ignoreCancelled=true)
    public void onCommand(PlayerCommandPreprocessEvent e){if(!enabled()||e.isCancelled())return;Player p=e.getPlayer();if(security.isLocked(p))return;String msg=e.getMessage().trim();String lower=msg.toLowerCase(Locale.ROOT);if(isSecondFactorCommand(lower))return;if(!applies(p)||!sensitive(lower))return;if(isSatisfied(p))return;e.setCancelled(true);pendingCommand.put(p.getUniqueId(),msg);audit.log("STEP_UP_REQUIRED",p.getName(),p.getName(),"command="+redact(lower));if(plugin.getTimeline()!=null)plugin.getTimeline().record(p.getUniqueId(),p.getName(),"STEP_UP_REQUIRED","command="+redact(lower));p.sendMessage(color(plugin.getConfig().getString("zero-trust.step-up.message","&b&lPremiumLoginForce &8» &eComando sensible. Confirma con &f/2fa <codigo>&e.")));}

    private boolean isSecondFactorCommand(String lower){
        String c=canonical(lower);
        return c.equals("/2fa")||c.startsWith("/2fa ");
    }
    private boolean applies(Player p){String scope=plugin.getConfig().getString("zero-trust.step-up.scope","PROTECTED");if("ALL".equalsIgnoreCase(scope))return true;if("CRITICAL".equalsIgnoreCase(scope))return plugin.getSecurityProfiles()!=null&&plugin.getSecurityProfiles().isCritical(p);return security.shouldProtect(p)||p.hasPermission("premiumloginforce.stepup.required");}
    private boolean sensitive(String lower){String input=canonical(lower);String root=input.split("\\s+",2)[0];for(String raw:plugin.getConfig().getStringList("zero-trust.step-up.protected-commands")){if(raw==null||raw.isBlank())continue;String x=canonical(raw);if(root.equals(x)||input.equals(x)||input.startsWith(x+" "))return true;}return false;}
    private String canonical(String command){String v=command==null?"":command.trim().toLowerCase(Locale.ROOT);if(v.isBlank())return v;if(!v.startsWith("/"))v="/"+v;String[] parts=v.split("\\s+",2);String root=parts[0];int colon=root.indexOf(':');if(colon>=0&&colon+1<root.length())root="/"+root.substring(colon+1);root=switch(root){case "/premiumloginforce"->"/plf";case "/twofactor","/plf2fa"->"/2fa";case "/authlogin","/loginplayer"->"/plogin";case "/adminpassword","/setpassword"->"/plfpassword";default->root;};return parts.length==2?root+" "+parts[1]:root;}
    private String redact(String cmd){String[] x=canonical(cmd).split("\\s+",2);return x[0];}
    private String color(String s){return org.bukkit.ChatColor.translateAlternateColorCodes('&',s==null?"":s);}
}
