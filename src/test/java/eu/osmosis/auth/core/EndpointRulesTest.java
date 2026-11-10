package eu.osmosis.auth.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import eu.osmosis.auth.core.EndpointRules.Kind;
import eu.osmosis.auth.core.EndpointRules.Rule;
import eu.osmosis.version.core.VersionController;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.util.StopWatch;
import org.springframework.web.HttpRequestHandler;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.resource.ResourceHttpRequestHandler;

class EndpointRulesTest {

    private final EndpointRules rules = new EndpointRules("test", List.of("/error", "/favicon.svg"));
    private final EndpointRules everythingPublic = new EndpointRules("test", List.of("/**"));

    private static HandlerMethod method(Class<?> type, String name) throws Exception {
        var m = type.getDeclaredMethod(name);
        return new HandlerMethod(type.getDeclaredConstructor().newInstance(), m);
    }

    private static MockHttpServletRequest get(String path) {
        return new MockHttpServletRequest("GET", path);
    }

    @Test
    void eachWayOfGettingItWrongIsNamed() throws Exception {
        assertThat(rules.problemWith(method(BadControllers.Bare.class, "bare"))).contains("neither");
        assertThat(rules.problemWith(method(BadControllers.BothOnMethod.class, "both"))).contains("the method has both");
        assertThat(rules.problemWith(method(BadControllers.BothOnClass.class, "both"))).contains("the class has both");
        assertThat(rules.problemWith(method(BadControllers.OtherServicesPrivilege.class, "other"))).contains("\"other:view\"");
        assertThat(rules.problemWith(method(BadControllers.MalformedPrivilege.class, "malformed"))).contains("\"test:View\"");
        assertThat(rules.problemWith(method(BadControllers.EmptyPrivilege.class, "empty"))).contains("names no privilege");
        for (String ok : new String[] {"list", "edit", "either", "any", "open"}) {
            assertThat(rules.problemWith(method(WallControllers.Things.class, ok))).as(ok).isNull();
        }
        assertThat(rules.problemWith(method(WallControllers.Lobby.class, "backRoom"))).isNull();
    }

    @Test
    void theMethodsAnnotationWinsOverTheClasss() throws Exception {
        assertThat(rules.forMethod(method(WallControllers.Things.class, "list"))).isEqualTo(Rule.require(List.of("test:view")));
        assertThat(rules.forMethod(method(WallControllers.Things.class, "edit"))).isEqualTo(Rule.require(List.of("test:edit")));
        assertThat(rules.forMethod(method(WallControllers.Things.class, "either")))
                .isEqualTo(Rule.require(List.of("test:edit", "test:admin")));
        assertThat(rules.forMethod(method(WallControllers.Things.class, "open")).kind()).isEqualTo(Kind.PUBLIC);
        assertThat(rules.forMethod(method(WallControllers.Lobby.class, "lobby")).kind()).isEqualTo(Kind.PUBLIC);
        assertThat(rules.forMethod(method(WallControllers.Lobby.class, "backRoom")))
                .isEqualTo(Rule.require(List.of("test:edit")));
        assertThat(rules.forMethod(method(BadControllers.Bare.class, "bare")).kind()).isEqualTo(Kind.DENY);
        assertThat(rules.forMethod(method(BadControllers.BothOnMethod.class, "both")).kind()).isEqualTo(Kind.DENY);
    }

    @Test
    void aPublicPathNeverOpensAControllerMethod() throws Exception {
        HandlerMethod list = method(WallControllers.Things.class, "list");
        assertThat(everythingPublic.forRequest(get("/things"), list)).isEqualTo(Rule.require(List.of("test:view")));
        assertThat(everythingPublic.forRequest(get("/bare"), method(BadControllers.Bare.class, "bare")).kind())
                .isEqualTo(Kind.DENY);
        assertThat(everythingPublic.forRequest(get("/anything"), null).kind()).isEqualTo(Kind.PUBLIC);
        assertThat(everythingPublic.forRequest(get("/app.js"), new ResourceHttpRequestHandler()).kind())
                .isEqualTo(Kind.PUBLIC);
    }

    @Test
    void everythingElseNeedsAnyPrivilegeOfThisServiceUnlessPublic() throws Exception {
        Rule anyOfThisApp = Rule.require(List.of("test:*"));
        assertThat(rules.forRequest(get("/nothing"), null)).isEqualTo(anyOfThisApp);
        assertThat(rules.forRequest(get("/app.js"), new ResourceHttpRequestHandler())).isEqualTo(anyOfThisApp);
        assertThat(rules.forRequest(get("/favicon.svg"), new ResourceHttpRequestHandler()).kind()).isEqualTo(Kind.PUBLIC);
        HttpRequestHandler odd = (request, response) -> {};
        assertThat(rules.forRequest(get("/odd"), odd).kind()).isEqualTo(Kind.DENY);
        assertThat(rules.forRequest(get("/favicon.svg"), odd).kind()).isEqualTo(Kind.PUBLIC);
        // Spring's own controllers (the error page) go by path like files do; StopWatch stands in for one.
        HandlerMethod springOwn = new HandlerMethod(new StopWatch(), StopWatch.class.getMethod("prettyPrint"));
        assertThat(rules.forRequest(get("/error"), springOwn).kind()).isEqualTo(Kind.PUBLIC);
        assertThat(rules.forRequest(get("/elsewhere"), springOwn)).isEqualTo(anyOfThisApp);
        assertThat(EndpointRules.mustDeclare(springOwn)).isFalse();
    }

    @Test
    void theVersionEndpointIsPublicAndTheMeEndpointNeedsAnyPrivilege() throws Exception {
        HandlerMethod version = method(VersionController.class, "version");
        assertThat(rules.forMethod(version).kind()).isEqualTo(Kind.PUBLIC);
        assertThat(EndpointRules.mustDeclare(version)).isFalse();
        HandlerMethod me = new HandlerMethod(new OsmosisMeController("test"), OsmosisMeController.class.getDeclaredMethod("me"));
        assertThat(rules.forMethod(me)).isEqualTo(Rule.require(List.of("test:*")));
        assertThat(everythingPublic.forRequest(get("/osmosis/me"), me)).isEqualTo(Rule.require(List.of("test:*")));
        assertThat(EndpointRules.mustDeclare(me)).isFalse();
    }

    @Test
    void theServiceNameIsRequiredAndChecked() {
        for (String bad : new String[] {null, "", "  ", "Home", "home_control", "-home", "home-", "home control", "home:x"}) {
            assertThatThrownBy(() -> EndpointRules.checkedService(bad)).as(String.valueOf(bad))
                    .isInstanceOf(AuthCoreStartupException.class);
        }
        assertThat(EndpointRules.checkedService(" home-control ")).isEqualTo("home-control");
        assertThat(EndpointRules.checkedService("x")).isEqualTo("x");
        assertThat(new EndpointRules("cart", List.of()).problemWith(method0())).contains("is not cart:<action>");
    }

    private static HandlerMethod method0() {
        try {
            return method(WallControllers.Things.class, "list"); // asks for test:view, which is not cart's
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
