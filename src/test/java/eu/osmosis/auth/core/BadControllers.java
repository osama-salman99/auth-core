package eu.osmosis.auth.core;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.RouterFunctions;
import org.springframework.web.servlet.function.ServerResponse;

/** One controller per way of failing the start-up check. Public so the separate-process app can use them. */
public final class BadControllers {

    private BadControllers() {}

    @RestController
    public static class Bare {
        @GetMapping("/bare")
        String bare() {
            return "bare";
        }
    }

    @RestController
    public static class BothOnMethod {
        @RequiresPrivilege("test:view")
        @PublicEndpoint
        @GetMapping("/both-method")
        String both() {
            return "both";
        }
    }

    @RestController
    @RequiresPrivilege("test:view")
    @PublicEndpoint
    public static class BothOnClass {
        @GetMapping("/both-class")
        String both() {
            return "both";
        }
    }

    @RestController
    public static class OtherServicesPrivilege {
        @RequiresPrivilege("other:view")
        @GetMapping("/other")
        String other() {
            return "other";
        }
    }

    @RestController
    public static class MalformedPrivilege {
        @RequiresPrivilege("test:View")
        @GetMapping("/malformed")
        String malformed() {
            return "malformed";
        }
    }

    @RestController
    public static class EmptyPrivilege {
        @RequiresPrivilege({})
        @GetMapping("/empty")
        String empty() {
            return "empty";
        }
    }

    /** Functional routes cannot carry the annotations at all. */
    @Configuration(proxyBeanMethods = false)
    public static class Routes {
        @Bean
        RouterFunction<ServerResponse> functionalRoutes() {
            return RouterFunctions.route().GET("/fn", request -> ServerResponse.ok().body("fn")).build();
        }
    }
}
