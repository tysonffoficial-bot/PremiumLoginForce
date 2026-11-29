package net.axelity.premiumloginforce;

import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

/** Critical-account notifications to Discord webhook and Gmail/SMTP. */
public final class CriticalAlertManager {
    private final PremiumLoginForce plugin;
    private final CryptoUtil crypto;
    private final AuditLogger audit;
    private final SecurityProfileManager profiles;
    private final TrustedDeviceManager devices;
    private final File file;
    private volatile YamlConfiguration cfg;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final Map<String, Long> cooldown = new ConcurrentHashMap<>();

    public CriticalAlertManager(PremiumLoginForce plugin, CryptoUtil crypto, AuditLogger audit,
                                SecurityProfileManager profiles, TrustedDeviceManager devices) {
        this.plugin=plugin; this.crypto=crypto; this.audit=audit; this.profiles=profiles; this.devices=devices;
        this.file=new File(plugin.getDataFolder(), "critical-alerts.yml");
    }

    public void initialize(){ if(!file.isFile()) plugin.saveResource("critical-alerts.yml",false); reload(); migrateSecrets(); }
    public synchronized void reload(){ cfg=YamlConfiguration.loadConfiguration(file); migrateSecrets(); }
    public boolean enabled(){ return plugin.getConfig().getBoolean("critical-alerts.enabled",true) && cfg!=null && cfg.getBoolean("critical-alerts.enabled",true); }

    private synchronized void migrateSecrets(){
        if(cfg==null)return; boolean changed=false;
        changed |= migrate("critical-alerts.discord.webhook-url","critical-alerts.discord.webhook-url-encrypted");
        changed |= migrate("critical-alerts.gmail.app-password","critical-alerts.gmail.app-password-encrypted");
        if(changed) try{cfg.save(file);}catch(Exception e){plugin.getLogger().warning("No se pudieron cifrar secretos de alertas: "+e.getMessage());}
    }
    private boolean migrate(String plainPath,String encPath){
        String plain=cfg.getString(plainPath,""); String enc=cfg.getString(encPath,"");
        if(plain==null||plain.isBlank()) return false;
        if(enc!=null&&!enc.isBlank()){ cfg.set(plainPath,""); return true; }
        cfg.set(encPath,crypto.encrypt(plain.trim())); cfg.set(plainPath,""); return true;
    }

    public void login(Player player, SessionManager.Session session, String method){
        if(!enabled()||!profiles.isCritical(player))return;
        if(!plugin.getConfig().getBoolean("critical-alerts.events.login-success",true))return;
        send("LOGIN_SUCCESS",player,session,method,"Acceso autenticado a cuenta crítica");
    }
    public void newIp(Player player){ if(enabled()&&profiles.isCritical(player)&&plugin.getConfig().getBoolean("critical-alerts.events.new-ip",true)) send("NEW_IP",player,null,"NEW_IP","Nueva IP detectada"); }
    public void newDevice(Player player){ if(enabled()&&profiles.isCritical(player)&&plugin.getConfig().getBoolean("critical-alerts.events.new-device-signal",true)) send("NEW_DEVICE_SIGNAL",player,null,"DEVICE_SIGNAL","Nueva señal de dispositivo"); }
    public void approvalPending(Player player){ if(enabled()&&profiles.isCritical(player)&&plugin.getConfig().getBoolean("critical-alerts.events.approval-pending",true)) send("APPROVAL_PENDING",player,null,"2FA+APPROVAL","Acceso esperando aprobación administrativa"); }
    public void passwordAdminChange(Player player,String actor){ if(enabled()&&profiles.isCritical(player)&&plugin.getConfig().getBoolean("critical-alerts.events.password-admin-change",true)) send("PASSWORD_ADMIN_CHANGE",player,null,"ADMIN:"+actor,"Contraseña modificada administrativamente"); }

    public void test(Player player, String actor){ send("TEST",player,plugin.getSessionManager()==null?null:plugin.getSessionManager().get(player.getUniqueId()),"TEST:"+actor,"Prueba manual de alertas críticas"); }

    private void send(String event, Player player, SessionManager.Session session, String method, String headline){
        long now=System.currentTimeMillis(); String cdKey=player.getUniqueId()+":"+event;
        long cd=Math.max(0,cfg.getLong("critical-alerts.cooldown-seconds",15))*1000L;
        Long last=cooldown.put(cdKey,now); if(last!=null&&now-last<cd)return;
        Map<String,String> vars=vars(player,session,method);
        audit.log("CRITICAL_ALERT", "SYSTEM", player.getName(), "event="+event+" channels="+channelStatus());
        CompletableFuture.runAsync(()->{
            if(cfg.getBoolean("critical-alerts.discord.enabled",false)) sendDiscord(event,headline,vars);
            if(cfg.getBoolean("critical-alerts.gmail.enabled",false)) sendEmail(event,vars);
        });
    }

    private Map<String,String> vars(Player p, SessionManager.Session s, String method){
        SecurityProfileManager.Profile profile=profiles.resolve(p); RiskEngine.Assessment risk=plugin.getRiskEngine().assess(p);
        String ip=plugin.getSecurityManager().currentIp(p);
        boolean fullDiscord=cfg.getBoolean("critical-alerts.privacy.include-full-ip-discord",false);
        boolean fullEmail=cfg.getBoolean("critical-alerts.privacy.include-full-ip-email",false);
        Map<String,String> v=new HashMap<>();
        v.put("player",p.getName()); v.put("uuid",p.getUniqueId().toString()); v.put("group",profile.group()); v.put("profile",profile.name());
        v.put("server",plugin.getConfig().getString("network-sync.server-name","server"));
        v.put("ip-discord",fullDiscord?(ip==null?"unknown":ip):plugin.getSecurityManager().maskIp(ip));
        v.put("ip-email",fullEmail?(ip==null?"unknown":ip):plugin.getSecurityManager().maskIp(ip));
        v.put("ip",plugin.getSecurityManager().maskIp(ip));
        v.put("session",s==null?"pending":s.id); v.put("risk",Integer.toString(risk.score())); v.put("risk_level",risk.level());
        v.put("method",method==null?"UNKNOWN":method); v.put("trusted_ip",Boolean.toString(plugin.getSecurityManager().isTrustedIp(p.getUniqueId(),ip)));
        v.put("trusted_device",Boolean.toString(devices.isTrusted(p))); v.put("device",devices.shortId(p));
        v.put("time",ZonedDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME)); return v;
    }

    private void sendDiscord(String event,String headline,Map<String,String> v){
        try{
            v = new HashMap<>(v); v.put("ip", v.getOrDefault("ip-discord", v.getOrDefault("ip", "unknown")));
            String url=crypto.decrypt(cfg.getString("critical-alerts.discord.webhook-url-encrypted","")); if(url==null||url.isBlank())return;
            if(!url.startsWith("https://"))return;
            String title=replace(cfg.getString("critical-alerts.discord.title","🚨 Acceso a cuenta crítica"),v);
            List<String> lines=cfg.getStringList("critical-alerts.discord.description");
            StringBuilder desc=new StringBuilder(); for(String line:lines){if(desc.length()>0)desc.append("\\n");desc.append(replace(line,v));}
            String mention=cfg.getString("critical-alerts.discord.mention","");
            String user=cfg.getString("critical-alerts.discord.username","PremiumLoginForce • Critical Security");
            int color=cfg.getInt("critical-alerts.discord.color",65535);
            String payload="{\"username\":\""+json(user)+"\",\"content\":\""+json(mention)+"\",\"embeds\":[{\"title\":\""+json(title)+"\",\"description\":\""+json(desc.toString())+"\",\"color\":"+color+",\"footer\":{\"text\":\"PremiumLoginForce 8.0 • "+json(event)+"\"}}]}";
            HttpRequest req=HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(7)).header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(payload,StandardCharsets.UTF_8)).build();
            HttpResponse<Void> r=http.send(req,HttpResponse.BodyHandlers.discarding());
            if(r.statusCode()<200||r.statusCode()>=300) audit.log("CRITICAL_DISCORD_FAIL","SYSTEM","-","status="+r.statusCode());
        }catch(Exception e){audit.log("CRITICAL_DISCORD_FAIL","SYSTEM","-","error="+safe(e.getMessage()));}
    }

    private void sendEmail(String event,Map<String,String> vars){
        vars = new HashMap<>(vars); vars.put("ip", vars.getOrDefault("ip-email", vars.getOrDefault("ip", "unknown")));
        String host=cfg.getString("critical-alerts.gmail.smtp-host","smtp.gmail.com"); int port=cfg.getInt("critical-alerts.gmail.smtp-port",587);
        String username=cfg.getString("critical-alerts.gmail.username",""); String password=crypto.decrypt(cfg.getString("critical-alerts.gmail.app-password-encrypted",""));
        String from=cfg.getString("critical-alerts.gmail.from-address",username); String fromName=cfg.getString("critical-alerts.gmail.from-name","PremiumLoginForce Security");
        if(username.isBlank()||password==null||password.isBlank()||from.isBlank())return;
        if(!cfg.getBoolean("critical-alerts.gmail.starttls",true) && !(host.equals("127.0.0.1")||host.equalsIgnoreCase("localhost"))) { audit.log("CRITICAL_EMAIL_FAIL","SYSTEM","-","reason=STARTTLS_REQUIRED"); return; }
        List<String> recipients=cfg.getStringList("critical-alerts.gmail.recipients"); if(recipients.isEmpty())return;
        String subject=replace(cfg.getString("critical-alerts.gmail.subject","[SECURITY] %player%"),vars);
        String body=String.join("\r\n",cfg.getStringList("critical-alerts.gmail.body")); body=replace(body,vars);
        try{smtp(host,port,username,password,from,fromName,recipients,subject,body);}
        catch(Exception e){audit.log("CRITICAL_EMAIL_FAIL","SYSTEM","-","event="+event+" error="+safe(e.getMessage()));}
    }

    private void smtp(String host,int port,String user,String pass,String from,String fromName,List<String> to,String subject,String body)throws Exception{
        Socket socket=new Socket(); socket.connect(new InetSocketAddress(host,port),5000); socket.setSoTimeout(8000);
        BufferedReader in=new BufferedReader(new InputStreamReader(socket.getInputStream(),StandardCharsets.US_ASCII));
        BufferedWriter out=new BufferedWriter(new OutputStreamWriter(socket.getOutputStream(),StandardCharsets.US_ASCII));
        expect(in,220); cmd(out,in,"EHLO premiumloginforce",250);
        if(cfg.getBoolean("critical-alerts.gmail.starttls",true)){
            cmd(out,in,"STARTTLS",220);
            SSLSocketFactory sf=(SSLSocketFactory)SSLSocketFactory.getDefault(); SSLSocket ssl=(SSLSocket)sf.createSocket(socket,host,port,true); ssl.setEnabledProtocols(new String[]{"TLSv1.3","TLSv1.2"});
            SSLParameters sslParams=ssl.getSSLParameters();
            if(cfg.getBoolean("critical-alerts.gmail.verify-hostname",true)) sslParams.setEndpointIdentificationAlgorithm("HTTPS");
            ssl.setSSLParameters(sslParams); ssl.startHandshake();
            socket=ssl; in=new BufferedReader(new InputStreamReader(socket.getInputStream(),StandardCharsets.US_ASCII)); out=new BufferedWriter(new OutputStreamWriter(socket.getOutputStream(),StandardCharsets.US_ASCII));
            cmd(out,in,"EHLO premiumloginforce",250);
        }
        write(out,"AUTH LOGIN"); expect(in,334); write(out,Base64.getEncoder().encodeToString(user.getBytes(StandardCharsets.UTF_8))); expect(in,334);
        write(out,Base64.getEncoder().encodeToString(pass.getBytes(StandardCharsets.UTF_8))); expect(in,235);
        cmd(out,in,"MAIL FROM:<"+from+">",250); for(String r:to)cmd(out,in,"RCPT TO:<"+r.trim()+">",250); cmd(out,in,"DATA",354);
        String encodedSubject="=?UTF-8?B?"+Base64.getEncoder().encodeToString(subject.getBytes(StandardCharsets.UTF_8))+"?=";
        String encodedFrom="=?UTF-8?B?"+Base64.getEncoder().encodeToString(fromName.getBytes(StandardCharsets.UTF_8))+"?=";
        out.write("From: "+encodedFrom+" <"+from+">\r\n"); out.write("To: "+String.join(", ",to)+"\r\n"); out.write("Subject: "+encodedSubject+"\r\n");
        out.write("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n");
        String encodedBody = Base64.getMimeEncoder(76, "\r\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(body.getBytes(StandardCharsets.UTF_8));
        out.write(encodedBody); out.write("\r\n.\r\n"); out.flush(); expect(in,250); write(out,"QUIT"); try{expect(in,221);}catch(Exception ignored){} socket.close();
        audit.log("CRITICAL_EMAIL_SENT","SYSTEM","-","recipients="+to.size());
    }

    private void cmd(BufferedWriter out,BufferedReader in,String command,int code)throws Exception{write(out,command);expect(in,code);} private void write(BufferedWriter out,String s)throws IOException{out.write(s+"\r\n");out.flush();}
    private void expect(BufferedReader in,int code)throws Exception{String line=in.readLine();if(line==null||line.length()<3||Integer.parseInt(line.substring(0,3))!=code)throw new IOException("SMTP expected "+code+" got "+safe(line)); while(line.length()>3&&line.charAt(3)=='-'){line=in.readLine();if(line==null)break;}}
    private String replace(String s,Map<String,String> v){String out=s==null?"":s;for(var e:v.entrySet())out=out.replace("%"+e.getKey()+"%",e.getValue());return out;}
    private String json(String s){return(s==null?"":s).replace("\\","\\\\").replace("\"","\\\"").replace("\n","\\n").replace("\r","");}
    private String safe(String s){if(s==null)return"unknown";s=s.replace('\n',' ').replace('\r',' ');return s.substring(0,Math.min(220,s.length()));}
    public String status(){return "discord="+cfg.getBoolean("critical-alerts.discord.enabled",false)+", gmail="+cfg.getBoolean("critical-alerts.gmail.enabled",false);}
    private String channelStatus(){return status();}
}
