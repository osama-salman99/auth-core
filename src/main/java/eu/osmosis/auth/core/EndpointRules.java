package eu.osmosis.auth.core;

import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.ParameterizableViewController;
import org.springframework.web.servlet.mvc.UrlFilenameViewController;
import org.springframework.web.servlet.resource.DefaultServletHttpRequestHandler;
import org.springframework.web.servlet.resource.ResourceHttpRequestHandler;

/**
 * Who may reach what, decided one way for the request-time check, the in-dispatch check and the
 * start-up check.
 *
 * <p>A request that lands on one of the app's controller methods is decided by that method's
 * annotations alone ({@link RequiresPrivilege} or {@link PublicEndpoint}; neither means no one), even if
 * a public path pattern covers its URL. Public paths decide only the rest: static files, view
 * controllers, Spring's own endpoints (the error page, actuator) and URLs nothing answers. Those need
 * {@code <service>:*} unless a public path matches; any other kind of handler is refused unless public.
 */
final class EndpointRules {

    enum Kind { PUBLIC, REQUIRE, DENY }

    record Rule(Kind kind, List<String> anyOf, String why) {
        static final Rule PUBLIC = new Rule(Kind.PUBLIC, List.of(), "public");

        static Rule require(List<String> anyOf) {
            return new Rule(Kind.REQUIRE, List.copyOf(anyOf), "needs " + String.join(" or ", anyOf));
        }

        static Rule deny(String why) {
            return new Rule(Kind.DENY, List.of(), why);
        }
    }

    static final Pattern SERVICE = Pattern.compile("[a-z0-9]([a-z0-9-]*[a-z0-9])?");
    /** version-core's {@code /version} controller; it cannot depend on auth-core, so it is known by name. */
    static final String VERSION_CONTROLLER = "eu.osmosis.version.core.VersionController";

    private final String service;
    private final Pattern privilegeName;
    private final RequestMatcher[] publicPaths;
    private final Rule anyOfThisApp;

    EndpointRules(String service, List<String> publicPatterns) {
        this.service = checkedService(service);
        this.privilegeName = Pattern.compile(Pattern.quote(this.service) + ":([a-z0-9-]+|\\*)");
        List<RequestMatcher> m = new ArrayList<>();
        for (String p : publicPatterns) m.add(PathPatternRequestMatcher.withDefaults().matcher(p));
        this.publicPaths = m.toArray(RequestMatcher[]::new);
        this.anyOfThisApp = Rule.require(List.of(this.service + ":*"));
    }

    static String checkedService(String service) {
        String s = service == null ? "" : service.trim();
        if (s.isEmpty()) {
            throw new AuthCoreStartupException("osmosis.auth.service is not set.",
                    "Set osmosis.auth.service to this service's privilege prefix (its subdomain, for example"
                            + " \"home-control\"). Every privilege this service checks starts with it.");
        }
        if (!SERVICE.matcher(s).matches()) {
            throw new AuthCoreStartupException("osmosis.auth.service \"" + s + "\" is not a valid prefix.",
                    "Use lower-case letters, digits and dashes only, like \"home-control\".");
        }
        return s;
    }

    String service() {
        return service;
    }

    /** The rule for a request, given the handler Spring MVC would run for it ({@code null}: none). */
    Rule forRequest(HttpServletRequest request, Object handler) {
        if (handler instanceof HandlerMethod hm && !isSpringOwn(hm)) return forMethod(hm);
        boolean isPublic = isPublicPath(request);
        if (isPublic) return Rule.PUBLIC;
        if (handler == null || handler instanceof HandlerMethod || isStaticOrView(handler)) return anyOfThisApp;
        return Rule.deny("a " + handler.getClass().getName() + " is not a controller method");
    }

    boolean isPublicPath(HttpServletRequest request) {
        for (RequestMatcher m : publicPaths) {
            if (m.matches(request)) return true;
        }
        return false;
    }

    private static boolean isStaticOrView(Object handler) {
        return handler instanceof ResourceHttpRequestHandler
                || handler instanceof DefaultServletHttpRequestHandler
                || handler instanceof ParameterizableViewController
                || handler instanceof UrlFilenameViewController;
    }

    /** Spring's own controllers (the error page, actuator) are decided by path, like static files. */
    static boolean isSpringOwn(HandlerMethod hm) {
        return hm.getBeanType().getName().startsWith("org.springframework.");
    }

    /** True for a controller method of the app (or a library) that must declare who may use it. */
    static boolean mustDeclare(HandlerMethod hm) {
        String type = hm.getBeanType().getName();
        return !isSpringOwn(hm) && !VERSION_CONTROLLER.equals(type)
                && !OsmosisMeController.class.getName().equals(type);
    }

    /** The rule for one of the app's controller methods: its annotations, the method's over the class's. */
    Rule forMethod(HandlerMethod hm) {
        String type = hm.getBeanType().getName();
        if (VERSION_CONTROLLER.equals(type)) return Rule.PUBLIC;
        if (OsmosisMeController.class.getName().equals(type)) return anyOfThisApp;
        String problem = problemWith(hm);
        if (problem != null) return Rule.deny(problem);
        RequiresPrivilege onMethod = hm.getMethodAnnotation(RequiresPrivilege.class);
        if (onMethod != null) return Rule.require(List.of(onMethod.value()));
        if (hm.hasMethodAnnotation(PublicEndpoint.class)) return Rule.PUBLIC;
        RequiresPrivilege onClass = AnnotatedElementUtils.findMergedAnnotation(hm.getBeanType(), RequiresPrivilege.class);
        if (onClass != null) return Rule.require(List.of(onClass.value()));
        return Rule.PUBLIC; // problemWith() guarantees the class is @PublicEndpoint here
    }

    /** What is wrong with a controller method's declaration, or {@code null} when it is fine. */
    String problemWith(HandlerMethod hm) {
        RequiresPrivilege mReq = hm.getMethodAnnotation(RequiresPrivilege.class);
        boolean mPub = hm.hasMethodAnnotation(PublicEndpoint.class);
        RequiresPrivilege cReq = AnnotatedElementUtils.findMergedAnnotation(hm.getBeanType(), RequiresPrivilege.class);
        boolean cPub = AnnotatedElementUtils.hasAnnotation(hm.getBeanType(), PublicEndpoint.class);
        if (mReq != null && mPub) return "the method has both @RequiresPrivilege and @PublicEndpoint";
        if (cReq != null && cPub) return "the class has both @RequiresPrivilege and @PublicEndpoint";
        RequiresPrivilege effective = mReq != null ? mReq : (mPub ? null : cReq);
        if (mReq == null && !mPub && cReq == null && !cPub) {
            return "it has neither @RequiresPrivilege nor @PublicEndpoint";
        }
        if (effective != null) {
            if (effective.value().length == 0) return "@RequiresPrivilege names no privilege";
            for (String p : effective.value()) {
                if (p == null || !privilegeName.matcher(p).matches()) {
                    return "privilege \"" + p + "\" is not " + service + ":<action> (lower-case letters,"
                            + " digits and dashes) or " + service + ":*";
                }
            }
        }
        return null;
    }
}
