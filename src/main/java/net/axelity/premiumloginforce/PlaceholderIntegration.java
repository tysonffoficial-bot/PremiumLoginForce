package net.axelity.premiumloginforce;

import me.clip.placeholderapi.expansion.PlaceholderExpansion;
import org.bukkit.entity.Player;

/** Optional PlaceholderAPI expansion: %premiumloginforce_*% */
public final class PlaceholderIntegration extends PlaceholderExpansion {
    private final PremiumLoginForce plugin;
    public PlaceholderIntegration(PremiumLoginForce plugin){this.plugin=plugin;}
    @Override public String getIdentifier(){return "premiumloginforce";}
    @Override public String getAuthor(){return "Axelity";}
    @Override public String getVersion(){return plugin.getDescription().getVersion();}
    @Override public boolean persist(){return true;}
    @Override public String onPlaceholderRequest(Player p,String id){
        if(p==null)return "";return switch(id.toLowerCase(java.util.Locale.ROOT)){
            case "authenticated"->Boolean.toString(plugin.apiIsAuthenticated(p));
            case "locked"->Boolean.toString(plugin.apiIsSecurityLocked(p));
            case "critical"->Boolean.toString(plugin.apiIsCritical(p));
            case "2fa"->Boolean.toString(plugin.getSecurityManager().hasTotp(p.getUniqueId()));
            case "trusted_ip"->Boolean.toString(plugin.getSecurityManager().isTrustedIp(p.getUniqueId(),plugin.getSecurityManager().currentIp(p)));
            case "trusted_device"->Boolean.toString(plugin.getTrustedDevices().isTrusted(p));
            case "risk_score"->Integer.toString(plugin.apiRiskScore(p));
            case "risk_level"->plugin.apiRiskLevel(p);
            case "session_id"->{String s=plugin.apiSessionId(p);yield s==null?"none":s;}
            case "profile"->plugin.getSecurityProfiles().resolve(p).name();
            case "group"->plugin.getSecurityProfiles().resolve(p).group();
            case "lockdown"->Boolean.toString(plugin.getSecurityManager().isLockdown());
            case "network"->plugin.getNetworkSync().status();
            case "deployment"->plugin.getDeployment()==null?"UNKNOWN":plugin.getDeployment().mode().name();
            case "frozen"->Boolean.toString(plugin.getAccountFreeze()!=null&&plugin.getAccountFreeze().isFrozen(p.getUniqueId()));
            case "stepup"->Boolean.toString(plugin.getStepUpAuth()!=null&&plugin.getStepUpAuth().isSatisfied(p));
            case "stepup_seconds"->Long.toString(plugin.getStepUpAuth()==null?0:plugin.getStepUpAuth().remaining(p));
            case "passkeys"->Integer.toString(plugin.getPasskeys()==null?0:plugin.getPasskeys().count(p.getUniqueId()));
            case "signed_session"->Boolean.toString(plugin.getSignedTokens()!=null&&plugin.getSignedTokens().latest(p.getUniqueId())!=null);
            default->null;};
    }
}
