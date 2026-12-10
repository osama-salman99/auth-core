package eu.osmosis.auth.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.boot.Banner;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * The start-up check, run in this JVM against real Spring Boot start-ups: one for each way an endpoint can
 * fail to say who may use it, plus a missing or malformed service name. It finds the refusal by its class
 * name only, so the same test can be run against a library that has no such class (and then fails).
 */
class EndpointGuardTest {

    private static final String REFUSAL = "AuthCoreStartupException";

    /** The refusal that stopped the start-up, or a failed assertion when the service started. */
    private static Throwable refusal(List<String> extraArgs, Class<?>... controllers) {
        SpringApplication app = new SpringApplication(GuardApps.sources(controllers));
        app.setRegisterShutdownHook(false);
        app.setBannerMode(Banner.Mode.OFF);
        List<String> args = new ArrayList<>(List.of("--server.port=0", "--SSO_SIGNING_KEY=guard-test-key"));
        args.addAll(extraArgs);
        Throwable failure = null;
        try (ConfigurableApplicationContext ignored = app.run(args.toArray(String[]::new))) {
            // started: the check let it through
        } catch (Throwable t) {
            failure = t;
        }
        assertThat(failure).as("the service must refuse to start").isNotNull();
        for (Throwable t = failure; t != null; t = t.getCause()) {
            if (t.getClass().getSimpleName().equals(REFUSAL)) return t;
        }
        throw new AssertionError("refused, but not by auth-core's check", failure);
    }

    private static Throwable refusal(Class<?>... controllers) {
        return refusal(List.of(), controllers);
    }

    @Test
    void aMethodWithNeitherAnnotationStopsTheStart() {
        assertThat(refusal(BadControllers.Bare.class).getMessage())
                .contains("1 endpoint does not say who may use it", "/bare",
                        BadControllers.Bare.class.getName() + "#bare",
                        "neither @RequiresPrivilege nor @PublicEndpoint");
    }

    @Test
    void bothAnnotationsOnAMethodStopTheStart() {
        assertThat(refusal(BadControllers.BothOnMethod.class).getMessage())
                .contains("/both-method", "the method has both");
    }

    @Test
    void bothAnnotationsOnAClassStopTheStart() {
        assertThat(refusal(BadControllers.BothOnClass.class).getMessage())
                .contains("/both-class", "the class has both");
    }

    @Test
    void anotherServicesPrivilegeStopsTheStart() {
        assertThat(refusal(BadControllers.OtherServicesPrivilege.class).getMessage())
                .contains("/other", "\"other:view\" is not test:<action>");
    }

    @Test
    void aMalformedPrivilegeStopsTheStart() {
        assertThat(refusal(BadControllers.MalformedPrivilege.class).getMessage())
                .contains("/malformed", "\"test:View\"");
    }

    @Test
    void anEmptyPrivilegeListStopsTheStart() {
        assertThat(refusal(BadControllers.EmptyPrivilege.class).getMessage())
                .contains("/empty", "names no privilege");
    }

    @Test
    void functionalRoutesStopTheStart() {
        assertThat(refusal(BadControllers.Routes.class).getMessage())
                .contains("RouterFunction bean \"functionalRoutes\"");
    }

    @Test
    void everyOffenderIsListedAtOnce() {
        assertThat(refusal(GuardApps.BAD).getMessage())
                .contains("7 endpoints do not say who may use them", "/bare", "/both-method", "/both-class",
                        "/other", "/malformed", "/empty", "functionalRoutes");
    }

    @Test
    void aMissingServiceNameStopsTheStart() {
        assertThat(refusal(List.of("--osmosis.auth.service="), GuardApps.GOOD).getMessage())
                .contains("osmosis.auth.service is not set");
    }

    @Test
    void aMalformedServiceNameStopsTheStart() {
        assertThat(refusal(List.of("--osmosis.auth.service=Home Control"), GuardApps.GOOD).getMessage())
                .contains("\"Home Control\" is not a valid prefix");
    }

    @Test
    void aMissingDomainStopsTheStart() {
        assertThat(refusal(List.of("--osmosis.auth.domain="), GuardApps.GOOD).getMessage())
                .contains("osmosis.auth.domain is not set");
    }

    @Test
    void aMissingOwnerStopsTheStart() {
        assertThat(refusal(List.of("--osmosis.auth.username="), GuardApps.GOOD).getMessage())
                .contains("osmosis.auth.username is not set");
    }

    @Test
    void aServiceThatDeclaresEverythingStarts() {
        SpringApplication app = new SpringApplication(GuardApps.sources(GuardApps.GOOD));
        app.setRegisterShutdownHook(false);
        app.setBannerMode(Banner.Mode.OFF);
        try (ConfigurableApplicationContext context = app.run("--server.port=0")) {
            assertThat(context.isActive()).isTrue();
        }
    }
}
