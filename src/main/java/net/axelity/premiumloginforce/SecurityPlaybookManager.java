package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import java.util.*;

/** Configurable incident-response playbooks. Destructive actions are explicit and audited. */
public final class SecurityPlaybookManager {
    private final PremiumLoginForce plugin; private final AuditLogger audit;
    public SecurityPlaybookManager(PremiumLoginForce p,AuditLogger a){plugin=p;audit=a;}
    public void trigger(String event,Player player,String detail){if(!plugin.getConfig().getBoolean("zero-trust.playbooks.enabled",true))return;String name=plugin.getConfig().getString("zero-trust.playbooks.event-map."+event.toUpperCase(Locale.ROOT));if(name==null||name.isBlank())return;execute(name,player,"EVENT:"+event,detail);}
    public Result execute(String name,Player p,String actor,String detail){List<String> actions=plugin.getConfig().getStringList("zero-trust.playbooks.definitions."+name+".actions");if(actions.isEmpty())return new Result(false,0,"NOT_FOUND");int done=0;for(String raw:actions){String a=raw==null?"":raw.trim().toUpperCase(Locale.ROOT);try{switch(a){case "CREATE_INCIDENT"->{if(plugin.getIncidentResponse()!=null)plugin.getIncidentResponse().open("PLAYBOOK_"+name.toUpperCase(Locale.ROOT),IncidentResponseManager.Severity.CRITICAL,p==null?"-":p.getName(),actor,"Automated security playbook",Map.of("detail",safe(detail)));done++;}case "FREEZE_ACCOUNT"->{if(p!=null){plugin.getAccountFreeze().freeze(p,actor,"Playbook "+name+": "+detail);done++;}}case "REVOKE_SESSIONS"->{if(p!=null&&plugin.getSessionManager()!=null){plugin.getSessionManager().revokeAll(p.getUniqueId(),actor);done++;}}case "REVOKE_TRUST"->{if(p!=null){plugin.getSecurityManager().revoke(p.getUniqueId(),p.getName(),p);done++;}}case "FORCE_LOGOUT"->{if(p!=null){plugin.getPremiumLoginHook().forceLogout(p);plugin.getSecurityManager().invalidate(p);done++;}}case "LOCKDOWN"->{plugin.getSecurityManager().setLockdown(true,actor);done++;}case "KICK"->{if(p!=null)Bukkit.getScheduler().runTask(plugin,()->{if(p.isOnline())p.kickPlayer(org.bukkit.ChatColor.translateAlternateColorCodes('&',plugin.getConfig().getString("zero-trust.playbooks.kick-message","&cSecurity response activated.")));});done++;}default->{}}}catch(Throwable t){audit.log("PLAYBOOK_ACTION_FAIL",actor,p==null?"-":p.getName(),"playbook="+name+" action="+a+" error="+safe(t.getMessage()));}}
        audit.log("PLAYBOOK_EXECUTE",actor,p==null?"-":p.getName(),"name="+name+" actions="+done+" detail="+safe(detail));if(p!=null&&plugin.getTimeline()!=null)plugin.getTimeline().record(p.getUniqueId(),p.getName(),"PLAYBOOK_EXECUTE","name="+name+" actions="+done);return new Result(true,done,"OK");}
    private String safe(String s){if(s==null)return "-";s=s.replace('\n',' ').replace('\r',' ');return s.substring(0,Math.min(160,s.length()));}public record Result(boolean success,int actions,String state){}
}
