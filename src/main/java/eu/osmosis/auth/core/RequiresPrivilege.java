package eu.osmosis.auth.core;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Who may call an endpoint: anyone holding at least one of these privileges (the owner holds them all).
 * Each name is {@code <service>:<action>}, or {@code <service>:*} for "any privilege of this service".
 * On a method it replaces what the class says. Every controller method in a service needs this or
 * {@link PublicEndpoint}; one with neither is refused at request time, and the service will not start.
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD})
public @interface RequiresPrivilege {
    String[] value();
}
