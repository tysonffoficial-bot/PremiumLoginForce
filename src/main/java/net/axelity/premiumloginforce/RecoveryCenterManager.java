package net.axelity.premiumloginforce;

import org.bukkit.entity.Player;
import java.util.*;

/** High-level recovery orchestration on top of TOTP backup codes and break-glass credentials. */
public final class RecoveryCenterManager {
    private final PremiumLoginForce plugin;private final AuditLogger audit;
    public RecoveryCenterManager(PremiumLoginForce p,AuditLogger a){plugin=p;audit=a;}
    public String status(Player p){int backup=plugin.getSecurityManager().hasTotp(p.getUniqueId())?1:0;int passkeys=plugin.getPasskeys()==null?0:plugin.getPasskeys().count(p.getUniqueId());boolean bg=plugin.getBreakGlass()!=null&&plugin.getBreakGlass().active(p);return "totp="+(backup==1)+", passkeys="+passkeys+", breakglassActive="+bg+", frozen="+plugin.getAccountFreeze().isFrozen(p.getUniqueId());}
    public List<String> regenerateTotpBackup(Player p,String actor){List<String> codes=plugin.getSecurityManager().regenerateBackupCodes(p.getUniqueId(),p.getName());audit.log("RECOVERY_CODES_ROTATE",actor,p.getName(),"count="+codes.size());return codes;}
}
