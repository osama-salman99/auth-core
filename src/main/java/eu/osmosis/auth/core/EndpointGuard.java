package eu.osmosis.auth.core;

import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.context.ApplicationContext;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.support.RouterFunctionMapping;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * Refuses to start a service in which any controller method does not say who may use it. Runs once
 * every bean exists and before the web server takes a request, and names every offender at once. A
 * functional route ({@link RouterFunction}) cannot carry the annotations, so any of those is refused too.
 * There is deliberately no setting to turn this off.
 */
final class EndpointGuard implements SmartInitializingSingleton {

    private final ApplicationContext context;
    private final EndpointRules rules;

    EndpointGuard(ApplicationContext context, EndpointRules rules) {
        this.context = context;
        this.rules = rules;
    }

    @Override
    public void afterSingletonsInstantiated() {
        List<String> problems = check();
        if (problems.isEmpty()) return;
        StringBuilder d = new StringBuilder("auth-core refused to start: ")
                .append(problems.size()).append(problems.size() == 1 ? " endpoint does" : " endpoints do")
                .append(" not say who may use ").append(problems.size() == 1 ? "it" : "them").append(':');
        for (String p : problems) d.append("\n  - ").append(p);
        throw new AuthCoreStartupException(d.toString(),
                "Give every controller method (or its class) @RequiresPrivilege(\"" + rules.service()
                        + ":<action>\") or @PublicEndpoint, and use annotated controllers instead of"
                        + " RouterFunction routes.");
    }

    List<String> check() {
        TreeSet<String> problems = new TreeSet<>();
        for (RequestMappingHandlerMapping mapping : context.getBeansOfType(RequestMappingHandlerMapping.class).values()) {
            for (var e : mapping.getHandlerMethods().entrySet()) {
                HandlerMethod hm = e.getValue();
                if (!EndpointRules.mustDeclare(hm)) continue;
                String problem = rules.problemWith(hm);
                if (problem != null) problems.add(describe(e.getKey(), hm) + ": " + problem);
            }
        }
        for (String name : context.getBeanNamesForType(RouterFunction.class)) {
            problems.add("RouterFunction bean \"" + name + "\": functional routes cannot declare a privilege");
        }
        for (var e : context.getBeansOfType(RouterFunctionMapping.class).entrySet()) {
            if (e.getValue().getRouterFunction() != null && context.getBeanNamesForType(RouterFunction.class).length == 0) {
                problems.add("RouterFunctionMapping \"" + e.getKey() + "\" has routes: functional routes cannot"
                        + " declare a privilege");
            }
        }
        return new ArrayList<>(problems);
    }

    private static String describe(RequestMappingInfo info, HandlerMethod hm) {
        return info + " " + hm.getBeanType().getName() + "#" + hm.getMethod().getName();
    }
}
