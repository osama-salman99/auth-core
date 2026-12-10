package eu.osmosis.auth.testapp;

import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Minimal host application for the wall tests — auth-core is a library, so the tests need something
 * for Spring Boot to boot. Each test adds the controllers it needs; an unmapped path still runs the
 * whole security chain, which is what many tests assert on.
 *
 * <p>It lives in a package that does <b>not</b> contain the library, so nothing of auth-core is
 * component-scanned and it arrives the only way it arrives in a real service: through
 * auto-configuration. A scan of the library's own package would process its configuration before every
 * auto-configuration, the opposite of what a consumer gets, and that ordering hid the forwarded-header
 * bean clash that once stopped every service using the library from starting.
 */
@SpringBootApplication
public class TestApp {}
