package net.axelity.premiumloginforce;

import org.bukkit.Bukkit;
import org.bukkit.entity.Player;

import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** Risk-driven containment engine. Defaults to incident-only to avoid destructive false positives. */
public final class AdaptiveDefenseManager {
    private final PremiumLoginForce plugin;
    private final IncidentResponseManager incidents;
    private final MaintenanceWindowManager maintenance;
    private final AuditLogger audit;
    private final Map<UUID,Long> lastResponse = new ConcurrentHashMap<>();

    public AdaptiveDefenseManager(PremiumLoginForce plugin, IncidentResponseManager incidents, MaintenanceWindowManager maintenance, AuditLogger audit){this.plugin=plugin;this.incidents=incidents;this.maintenance=maintenance;this.audit=audit;}
    public boolean enabled(){return plugin.getConfig().getBoolean("security-operations.adaptive-defense.enabled",true);}
    public String mode(){return plugin.getConfig().getString("security-operations.adaptive-defense.mode","ALERT_ONLY").toUpperCase(java.util.Locale.ROOT);}

    public Decision evaluate(Player p, SessionManager.Session session){
        int score=session==null?plugin.getRiskEngine().assess(p).score():session.riskScore;
        int high=Math.max(1,plugin.getConfig().getInt("security-operations.adaptive-defense.high-risk-threshold",80));
        int critical=Math.max(high,plugin.getConfig().getInt("security-operations.adaptive-defense.critical-risk-threshold",95));
        String level=score>=critical?"CRITICAL":score>=high?"HIGH":"NORMAL";
        if(!enabled()||score<high)return new Decision(score,level,"NONE",false);
        long now=System.currentTimeMillis();long cooldown=Math.max(5,plugin.getConfig().getLong("security-operations.adaptive-defense.response-cooldown-seconds",60))*1000L;
        Long prev=lastResponse.put(p.getUniqueId(),now);if(prev!=null&&now-prev<cooldown)return new Decision(score,level,"COOLDOWN",false);
        IncidentResponseManager.Severity sev=score>=critical?IncidentResponseManager.Severity.CRITICAL:IncidentResponseManager.Severity.HIGH;
        incidents.open("ADAPTIVE_RISK",sev,p.getName(),"ADAPTIVE_DEFENSE","Riesgo de autenticacion elevado",Map.of("risk",Integer.toString(score),"level",level,"mode",mode()));
        if(maintenance.active()) { audit.log("ADAPTIVE_SUPPRESSED","SYSTEM",p.getName(),"risk="+score+" maintenance=true"); return new Decision(score,level,"MAINTENANCE_SUPPRESSED",false); }
        String action=score>=critical?plugin.getConfig().getString("security-operations.adaptive-defense.critical-action",mode()):plugin.getConfig().getString("security-operations.adaptive-defense.high-action","ALERT_ONLY");
        if(action==null)action="ALERT_ONLY";action=action.toUpperCase(java.util.Locale.ROOT);
        boolean contained=false;
        switch(action){
            case "FORCE_REAUTH"->{contained=plugin.apiForceReauthentication(p,"ADAPTIVE_DEFENSE");}
            case "KICK"->{contained=true;Bukkit.getScheduler().runTask(plugin,()->{if(p.isOnline())p.kickPlayer("PremiumLoginForce: verificacion de seguridad requerida.");});}
            case "LOCKDOWN"->{contained=true;plugin.getSecurityManager().setLockdown(true,"ADAPTIVE_DEFENSE");}
            default->action="ALERT_ONLY";
        }
        audit.log("ADAPTIVE_DECISION","SYSTEM",p.getName(),"risk="+score+" level="+level+" action="+action+" contained="+contained);
        return new Decision(score,level,action,contained);
    }
    public record Decision(int score,String level,String action,boolean contained){}
}
