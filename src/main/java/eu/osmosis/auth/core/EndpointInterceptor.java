package eu.osmosis.auth.core;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Set;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * The same rule checked again on the handler the dispatcher actually picked, just before it runs. The
 * wall in front already decided; this catches a request the wall saw differently and any security chain
 * of an app's own that does not use auth-core's decision (a design tool's own chain, for one).
 */
final class EndpointInterceptor implements HandlerInterceptor {

    private final EndpointRules rules;

    EndpointInterceptor(EndpointRules rules) {
        this.rules = rules;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        if (!(handler instanceof HandlerMethod hm) || EndpointRules.isSpringOwn(hm)) return true;
        EndpointRules.Rule rule = rules.forMethod(hm);
        boolean ok = switch (rule.kind()) {
            case PUBLIC -> true;
            case DENY -> false;
            case REQUIRE -> {
                Set<String> held = Privileges.of(SecurityContextHolder.getContext().getAuthentication());
                boolean any = false;
                for (String p : rule.anyOf()) any |= Privileges.matches(held, p);
                yield any;
            }
        };
        if (!ok) throw new AuthorizationDeniedException("Access Denied", new AuthorizationDecision(false));
        return true;
    }
}
