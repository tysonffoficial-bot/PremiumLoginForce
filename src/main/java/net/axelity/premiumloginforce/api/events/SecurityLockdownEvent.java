package net.axelity.premiumloginforce.api.events;
import org.bukkit.event.Event;import org.bukkit.event.HandlerList;
public final class SecurityLockdownEvent extends Event{private static final HandlerList HANDLERS=new HandlerList();private final boolean enabled;private final String actor;public SecurityLockdownEvent(boolean enabled,String actor){this.enabled=enabled;this.actor=actor;}public boolean isEnabled(){return enabled;}public String getActor(){return actor;}@Override public HandlerList getHandlers(){return HANDLERS;}public static HandlerList getHandlerList(){return HANDLERS;}}
