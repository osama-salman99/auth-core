package eu.osmosis.auth.core;

import jakarta.servlet.http.HttpServletRequest;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.function.Supplier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.core.annotation.AnnotationAwareOrderComparator;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.handler.MappedInterceptor;

/**
 * The shared login wall. Single sign-on lives at {@code auth.<domain>} (see
 * {@code osmosis.auth.domain}) — a service using this never
 * shows a login form or checks a password; it only validates the shared {@code osmosis_sso} cookie
 * and, when there isn't one, bounces the browser to the central login with a {@code ?next} back to
 * where it was going.
 *
 * <p><b>The wall is default-DENY, and every endpoint says who may use it.</b> A controller method is
 * decided by its own {@link RequiresPrivilege} or {@link PublicEndpoint} (one with neither is refused, and
 * the service will not even start with one; see {@link EndpointGuard}). Everything else — static files,
 * view controllers, the error page, URLs nothing answers — needs any privilege of this service
 * ({@code <service>:*}) unless it is in {@link #PUBLIC_BASE} or {@code osmosis.auth.public-paths}.
 * A public path never opens a controller method that asks for a privilege.
 */
@Configuration
public class SsoSecurityConfig {

    /**
     * Only these stay public by default: Spring's error page, the shared static assets (the app's
     * icons and its colour among them) and the version endpoint. {@code /actuator/**} is the Spring Boot management endpoints — they live on
     * a separate 127.0.0.1-only port (never exposed through the reverse proxy), and a deployer polls
     * /actuator/health to decide rollback, so they must NOT be walled (a walled 302 would make a
     * redirect-following health check see the login page as a healthy 200).
     */
    private static final String[] PUBLIC_BASE = {
        "/error",
        "/actuator/**",
        "/app.css", "/app.js", "/version",
        "/favicon.svg", "/favicon.png", "/favicon.ico", "/apple-touch-icon.png",
        "/brand.css"   // the app's colour, read by the launcher like its favicon
    };

    /**
     * The domain every service lives under ({@code osmosis.auth.domain}, or {@code BASE_DOMAIN} so every
     * service can share one setting). The login cookie is shared by every host under it, and the central
     * login is looked for at {@code https://auth.<domain>/} unless {@code osmosis.auth.url} names it
     * outright. Required: the service will not start without it.
     */
    @Value("${osmosis.auth.domain:${BASE_DOMAIN:}}")
    private String domain;

    /**
     * Where the central login lives, when it is not at {@code https://auth.<domain>/} (a local setup,
     * say, with the login on {@code http://localhost:8210/}). Note the value is the login *page* —
     * the form is served at the root, and {@code ?next=} is appended to it. Pointing this at a path
     * that only accepts POST (e.g. {@code .../login}) is what produces a 405 on the redirect, so the
     * trailing form is normalised below.
     */
    @Value("${osmosis.auth.url:}")
    private String authUrl;

    // Comma-separated Ant patterns to leave OUTSIDE the wall.
    @Value("${osmosis.auth.public-paths:}")
    private String publicPaths;

    @Value("${osmosis.auth.csrf-ignore-patterns:}")
    private String csrfIgnorePatterns;

    // Dedicated random SSO cookie signing key, the same one the login service signs with.
    @Value("${SSO_SIGNING_KEY:}")
    private String ssoKey;

    /**
     * The owner's login name ({@code osmosis.auth.username}, or {@code ADMIN_USERNAME} as the login service
     * reads it): the only name a v1 cookie counts for. Required: the service will not start without it.
     */
    @Value("${osmosis.auth.username:${ADMIN_USERNAME:}}")
    private String adminUsername;

    /** This service's privilege prefix, e.g. {@code notes}. Required: the service will not start without it. */
    @Value("${osmosis.auth.service:}")
    private String service;

    /** Where a guest's privileges are asked for; the loopback listener in front of osmosis-auth by default. */
    @Value("${osmosis.auth.lookup-url:}")
    private String lookupUrl;

    /** The name shown on the "no access" page; the service prefix in words when unset. */
    @Value("${osmosis.auth.app-name:}")
    private String appName;

    @Bean
    EndpointRules osmosisEndpointRules() {
        List<String> all = new ArrayList<>(Arrays.asList(PUBLIC_BASE));
        all.addAll(Arrays.asList(splitTrimmed(publicPaths)));
        return new EndpointRules(service, all);
    }

    /** How long one privilege lookup may take; only tests on a busy build server change it. */
    @Value("${osmosis.auth.lookup-timeout:1500ms}")
    private Duration lookupTimeout;

    @Bean
    PrivilegeLookup osmosisPrivilegeLookup() {
        return new PrivilegeLookup(lookupUrl, lookupTimeout);
    }

    @Bean
    AccessRecheck osmosisAccessRecheck() {
        return new AccessRecheck();
    }

    @Bean
    OsmosisMeController osmosisMeController(EndpointRules osmosisEndpointRules) {
        return new OsmosisMeController(osmosisEndpointRules.service());
    }

    @Bean
    EndpointGuard osmosisEndpointGuard(ApplicationContext context, EndpointRules osmosisEndpointRules) {
        return new EndpointGuard(context, osmosisEndpointRules);
    }

    @Bean
    MappedInterceptor osmosisEndpointInterceptor(EndpointRules osmosisEndpointRules) {
        return new MappedInterceptor(null, new EndpointInterceptor(osmosisEndpointRules));
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, EndpointRules osmosisEndpointRules,
            PrivilegeLookup osmosisPrivilegeLookup, ApplicationContext context) throws Exception {
        domain = checkedDomain(domain);
        adminUsername = checkedOwner(adminUsername);
        String loginUrl = normalizedAuthUrl();
        var decide = new EndpointAuthorizationManager(osmosisEndpointRules, handlerMappings(context));

        // An endpoint shared with another site under the domain through @CrossOrigin: the browser's preflight
        // (an OPTIONS with no cookie) is answered here from that annotation, ahead of the login check,
        // or a shared POST could never be made. Endpoints without the annotation are untouched.
        http.cors(Customizer.withDefaults())
                .authorizeHttpRequests(auth -> auth.anyRequest().access(decide))
                // A valid shared osmosis_sso cookie authenticates the request (from a login on any
                // surface, or one that survived a restart): the owner with every privilege, anyone
                // else with what osmosis-auth says they hold.
                .addFilterBefore(new SsoCookieAuthFilter(ssoKey, adminUsername, osmosisPrivilegeLookup),
                        UsernamePasswordAuthenticationFilter.class)
                // No local login: send unauthenticated browsers to the central login, ?next back here.
                // Someone signed in but refused gets a 403 instead (the "no access" page when they hold
                // nothing here at all), never the login, which would only send them back.
                .exceptionHandling(e -> e
                        .authenticationEntryPoint((request, response, ex) -> response.sendRedirect(loginUrl
                                + "?next=" + URLEncoder.encode(currentUrl(request), StandardCharsets.UTF_8)))
                        .accessDeniedHandler(new NoAccessHandler(osmosisEndpointRules.service(),
                                displayName(osmosisEndpointRules.service()), loginUrl,
                                "https://" + SsoCookie.siteDomain(domain) + "/")))
                .logout(logout -> logout
                        // Clear the shared cookie (global logout) and return to the central login.
                        .logoutSuccessUrl(loginUrl)
                        .addLogoutHandler((request, response, authentication) ->
                                response.addHeader("Set-Cookie", clearCookieHeader(request)))
                        .deleteCookies("JSESSIONID")
                        .permitAll());

        String[] csrfPatterns = splitTrimmed(csrfIgnorePatterns);
        if (csrfPatterns.length > 0) {
            http.csrf(csrf -> csrf.ignoringRequestMatchers(csrfPatterns));
        }

        return http.build();
    }

    /**
     * The login form is served at the root of the auth host, and this appends {@code ?next=}. A
     * value without a trailing slash would build {@code https://auth.example.org?next=…}, so
     * normalise it rather than trusting whoever set the property.
     */
    private String normalizedAuthUrl() {
        String url = (authUrl == null || authUrl.isBlank())
                ? "https://auth." + SsoCookie.siteDomain(domain) + "/" : authUrl.trim();
        return url.endsWith("/") ? url : url + "/";
    }

    /** The site domain, tidied; a service without one refuses to start. */
    static String checkedDomain(String configured) {
        String d = SsoCookie.siteDomain(configured);
        if (d.isEmpty()) {
            throw new AuthCoreStartupException("osmosis.auth.domain is not set.",
                    "Set osmosis.auth.domain (or BASE_DOMAIN) to the domain every service lives under, for"
                            + " example \"example.org\". The login is expected at https://auth.<domain>/ and its"
                            + " cookie is shared by every host under it. Use \"localhost\" for a local setup.");
        }
        return d;
    }

    /** The owner's login name, trimmed; a service without one refuses to start. */
    static String checkedOwner(String configured) {
        String o = configured == null ? "" : configured.trim();
        if (o.isEmpty()) {
            throw new AuthCoreStartupException("osmosis.auth.username is not set.",
                    "Set osmosis.auth.username (or ADMIN_USERNAME) to the owner's login name, the same one the"
                            + " login service uses. The owner holds every privilege.");
        }
        return o;
    }

    /**
     * The handler mappings the dispatcher uses, in its order: every HandlerMapping bean, sorted the way
     * {@code DispatcherServlet} sorts them. Read on first use, when the context is complete.
     */
    private static Supplier<List<HandlerMapping>> handlerMappings(ApplicationContext context) {
        return new Supplier<>() {
            private volatile List<HandlerMapping> found;

            @Override
            public List<HandlerMapping> get() {
                List<HandlerMapping> f = found;
                if (f == null) {
                    List<HandlerMapping> all = new ArrayList<>(context.getBeansOfType(HandlerMapping.class).values());
                    AnnotationAwareOrderComparator.sort(all);
                    found = f = List.copyOf(all);
                }
                return f;
            }
        };
    }

    /** The URL the browser asked for, query included, as seen through the proxy's forwarded headers. */
    static String currentUrl(HttpServletRequest request) {
        StringBuffer url = request.getRequestURL();
        if (request.getQueryString() != null) url.append('?').append(request.getQueryString());
        return url.toString();
    }

    private String displayName(String prefix) {
        if (appName != null && !appName.isBlank()) return appName.trim();
        StringBuilder b = new StringBuilder();
        for (String word : prefix.split("-")) {
            if (word.isEmpty()) continue;
            if (!b.isEmpty()) b.append(' ');
            b.append(word.substring(0, 1).toUpperCase(Locale.ROOT)).append(word.substring(1));
        }
        return b.toString();
    }

    // Must name the same Domain the login set, or the browser keeps the cookie it is meant to drop.
    private String clearCookieHeader(HttpServletRequest req) {
        String c = SsoCookie.NAME + "=" + SsoCookie.domainAttribute(domain)
                + "; Path=/; Max-Age=0; HttpOnly; SameSite=Lax";
        return req.isSecure() ? c + "; Secure" : c;
    }

    private static String[] splitTrimmed(String value) {
        if (value == null || value.isBlank()) return new String[0];
        return Arrays.stream(value.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toArray(String[]::new);
    }
}
