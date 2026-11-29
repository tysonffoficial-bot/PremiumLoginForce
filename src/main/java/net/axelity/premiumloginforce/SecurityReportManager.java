package net.axelity.premiumloginforce;

import org.bukkit.entity.Player;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;

/** Generates a redacted incident-response report. No secrets, passwords, hashes or raw IPs. */
public final class SecurityReportManager {
    private final PremiumLoginForce plugin;
    public SecurityReportManager(PremiumLoginForce plugin){this.plugin=plugin;}
    public File export(Player p) throws Exception {
        File dir=new File(plugin.getDataFolder(),"reports");if(!dir.exists())dir.mkdirs();
        SessionManager.Session s=plugin.getSessionManager().get(p.getUniqueId());
        var risk=plugin.getRiskEngine().assess(p);var profile=plugin.getSecurityProfiles().resolve(p);
        int incidents=plugin.getIncidentResponse()==null?0:(int)plugin.getIncidentResponse().list(true).stream().filter(i->i.player().equalsIgnoreCase(p.getName())).count();
        String json="{\n"+
                "  \"generated_at\": \""+j(Instant.now().toString())+"\",\n"+
                "  \"player\": \""+j(p.getName())+"\",\n"+
                "  \"uuid\": \""+p.getUniqueId()+"\",\n"+
                "  \"profile\": \""+j(profile.name())+"\",\n"+
                "  \"group\": \""+j(profile.group())+"\",\n"+
                "  \"critical\": "+profile.critical()+",\n"+
                "  \"authenticated\": "+plugin.apiIsAuthenticated(p)+",\n"+
                "  \"security_locked\": "+plugin.apiIsSecurityLocked(p)+",\n"+
                "  \"masked_ip\": \""+j(plugin.getSecurityManager().maskIp(plugin.getSecurityManager().currentIp(p)))+"\",\n"+
                "  \"totp_enabled\": "+plugin.getSecurityManager().hasTotp(p.getUniqueId())+",\n"+
                "  \"trusted_device\": "+plugin.getTrustedDevices().isTrusted(p)+",\n"+
                "  \"risk_score\": "+risk.score()+",\n"+
                "  \"risk_level\": \""+j(risk.level())+"\",\n"+
                "  \"session_id\": \""+j(s==null?"":s.id)+"\",\n"+
                "  \"related_incidents\": "+incidents+"\n"+
                "}\n";
        File out=new File(dir,"security-report-"+p.getName().replaceAll("[^A-Za-z0-9_-]","_")+"-"+System.currentTimeMillis()+".json");
        Files.writeString(out.toPath(),json,StandardCharsets.UTF_8);
        plugin.getAuditLogger().log("SECURITY_REPORT_EXPORT","SYSTEM",p.getName(),"file="+out.getName());
        return out;
    }
    private String j(String s){if(s==null)return "";return s.replace("\\","\\\\").replace("\"","\\\"").replace("\n","\\n").replace("\r","");}
}
