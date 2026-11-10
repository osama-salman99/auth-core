package eu.osmosis.auth.core;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.web.servlet.HandlerExecutionChain;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.util.ServletRequestPathUtils;

/**
 * The wall's decision for every request: find the handler Spring MVC will run for it, then apply
 * {@link EndpointRules}. A guest's privileges are only fetched when the rule needs them, so a public
 * endpoint never causes a lookup.
 */
final class EndpointAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    private static final Logger log = LoggerFactory.getLogger(EndpointAuthorizationManager.class);
    private static final AuthorizationDecision GRANTED = new AuthorizationDecision(true);
    private static final AuthorizationDecision DENIED = new AuthorizationDecision(false);

    private final EndpointRules rules;
    private final Supplier<List<HandlerMapping>> mappings;

    /** {@code mappings}: the dispatcher's handler mappings, in the order it tries them. */
    EndpointAuthorizationManager(EndpointRules rules, Supplier<List<HandlerMapping>> mappings) {
        this.rules = rules;
        this.mappings = mappings;
    }

    @Override
    public AuthorizationResult authorize(Supplier<? extends Authentication> authentication,
            RequestAuthorizationContext context) {
        HttpServletRequest request = context.getRequest();
        EndpointRules.Rule rule = rules.forRequest(request, handlerFor(request));
        return switch (rule.kind()) {
            case PUBLIC -> GRANTED;
            case DENY -> {
                log.warn("Refused {} {}: {}", request.getMethod(), request.getRequestURI(), rule.why());
                yield DENIED;
            }
            case REQUIRE -> {
                Set<String> held = Privileges.of(authentication.get());
                boolean ok = false;
                for (String p : rule.anyOf()) ok |= Privileges.matches(held, p);
                yield ok ? GRANTED : DENIED;
            }
        };
    }

    /** The handler the dispatcher would pick, or {@code null} when none matches or it cannot be told. */
    Object handlerFor(HttpServletRequest request) {
        List<HandlerMapping> all = mappings.get();
        if (all == null || all.isEmpty()) return null;
        HttpServletRequest probe = new IsolatedAttributes(request);
        try {
            ServletRequestPathUtils.parseAndCache(probe);
            for (HandlerMapping mapping : all) {
                HandlerExecutionChain chain = mapping.getHandler(probe);
                if (chain != null) return chain.getHandler();
            }
        } catch (Exception e) {
            // e.g. the path matches but not the method (a 405 to come): no handler will run.
            log.debug("No handler for {} {}: {}", request.getMethod(), request.getRequestURI(), e.toString());
        }
        return null;
    }

    /**
     * Looking a handler up writes request attributes (the matched pattern, path variables, the parsed
     * path). They must not leak into the real dispatch, so they go into a map of their own here.
     */
    private static final class IsolatedAttributes extends HttpServletRequestWrapper {
        private final Map<String, Object> local = new HashMap<>();
        private final Set<String> removed = new HashSet<>();

        IsolatedAttributes(HttpServletRequest request) {
            super(request);
        }

        @Override
        public Object getAttribute(String name) {
            if (local.containsKey(name)) return local.get(name);
            return removed.contains(name) ? null : super.getAttribute(name);
        }

        @Override
        public void setAttribute(String name, Object value) {
            if (value == null) {
                removeAttribute(name);
                return;
            }
            removed.remove(name);
            local.put(name, value);
        }

        @Override
        public void removeAttribute(String name) {
            local.remove(name);
            removed.add(name);
        }

        @Override
        public Enumeration<String> getAttributeNames() {
            Set<String> names = new HashSet<>(Collections.list(super.getAttributeNames()));
            names.removeAll(removed);
            names.addAll(local.keySet());
            return Collections.enumeration(names);
        }
    }
}
