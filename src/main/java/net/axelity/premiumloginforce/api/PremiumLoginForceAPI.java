package net.axelity.premiumloginforce.api;

import net.axelity.premiumloginforce.PremiumLoginForce;
import org.bukkit.entity.Player;

import java.util.Optional;
import java.util.UUID;

/** Stable public API for integrations. No reflection against PremiumLoginForce internals is required. */
public final class PremiumLoginForceAPI {
    private static volatile PremiumLoginForce plugin;
    private PremiumLoginForceAPI() {}
    public static void initialize(PremiumLoginForce instance){plugin=instance;}
    public static boolean available(){return plugin!=null&&plugin.isEnabled();}
    private static PremiumLoginForce p(){if(!available())throw new IllegalStateException("PremiumLoginForce no esta disponible");return plugin;}

    public static boolean isAuthenticated(Player player){return p().apiIsAuthenticated(player);}
    public static boolean isSecurityLocked(Player player){return p().apiIsSecurityLocked(player);}
    public static boolean isCriticalAccount(Player player){return p().apiIsCritical(player);}
    public static int getRiskScore(Player player){return p().apiRiskScore(player);}
    public static String getRiskLevel(Player player){return p().apiRiskLevel(player);}
    public static Optional<String> getSessionId(Player player){return Optional.ofNullable(p().apiSessionId(player));}
    public static boolean forceReauthentication(Player player,String actor){return p().apiForceReauthentication(player,actor);}

    // V8 Zero-Trust surfaces
    public static String getDeploymentMode(){return p().getDeployment()==null?"UNKNOWN":p().getDeployment().mode().name();}
    public static boolean isFrozen(Player player){return p().getAccountFreeze()!=null&&p().getAccountFreeze().isFrozen(player.getUniqueId());}
    public static boolean isStepUpSatisfied(Player player){return p().getStepUpAuth()!=null&&p().getStepUpAuth().isSatisfied(player);}
    public static long getStepUpRemainingSeconds(Player player){return p().getStepUpAuth()==null?0:p().getStepUpAuth().remaining(player);}
    public static int getPasskeyCount(Player player){return p().getPasskeys()==null?0:p().getPasskeys().count(player.getUniqueId());}
    public static boolean hasSignedSession(Player player){return p().getSignedTokens()!=null&&p().getSignedTokens().latest(player.getUniqueId())!=null;}
    public static boolean verifySignedSession(String token){return p().getSignedTokens()!=null&&p().getSignedTokens().verify(token).valid();}
    public static Optional<UUID> getSignedSessionSubject(String token){if(p().getSignedTokens()==null)return Optional.empty();var v=p().getSignedTokens().verify(token);return v.valid()?Optional.ofNullable(v.uuid()):Optional.empty();}
}
