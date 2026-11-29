package net.axelity.premiumloginforce.api.events;

import org.bukkit.entity.Player;
import org.bukkit.event.Event;
import org.bukkit.event.HandlerList;

/** Fired after a fresh factor grants a temporary privileged Step-Up window. */
public final class StepUpGrantedEvent extends Event {
    private static final HandlerList HANDLERS = new HandlerList();
    private final Player player; private final String method; private final long expiresAt;
    public StepUpGrantedEvent(Player player, String method, long expiresAt){this.player=player;this.method=method;this.expiresAt=expiresAt;}
    public Player getPlayer(){return player;} public String getMethod(){return method;} public long getExpiresAt(){return expiresAt;}
    @Override public HandlerList getHandlers(){return HANDLERS;} public static HandlerList getHandlerList(){return HANDLERS;}
}
