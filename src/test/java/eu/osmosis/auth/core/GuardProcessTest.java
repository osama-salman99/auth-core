package eu.osmosis.auth.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/**
 * The start-up check as the deployer sees it: a separate Java process, started the way a service is,
 * must exit with a non-zero code and say why. A service that never starts never passes the health
 * check, so the deployer keeps the running release.
 */
class GuardProcessTest {

    private record Run(int exitCode, String output) {}

    private static Run run(String... args) throws Exception {
        String java = ProcessHandle.current().info().command()
                .orElse(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        List<String> command = new ArrayList<>(List.of(java, "-Xmx256m", "-XX:TieredStopAtLevel=1",
                "-cp", System.getProperty("java.class.path"), GuardApps.class.getName()));
        command.addAll(List.of(args));
        command.add("--server.port=0");
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        CompletableFuture<String> output = CompletableFuture.supplyAsync(() -> {
            try {
                return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            } catch (Exception e) {
                return "(output unreadable: " + e + ")";
            }
        });
        if (!process.waitFor(120, TimeUnit.SECONDS)) {
            process.destroyForcibly().waitFor(10, TimeUnit.SECONDS);
            throw new AssertionError("the service neither started nor failed within 120 s:\n"
                    + output.getNow("(no output)"));
        }
        return new Run(process.exitValue(), output.get(10, TimeUnit.SECONDS));
    }

    @Test
    void aServiceWithUndeclaredEndpointsExitsNonZeroAndNamesThemAll() throws Exception {
        Run r = run("bad");
        assertThat(r.exitCode()).as(r.output()).isNotZero();
        assertThat(r.output()).contains("APPLICATION FAILED TO START",
                "7 endpoints do not say who may use them", "/bare", "/both-method", "/both-class", "/other",
                "/malformed", "/empty", "functionalRoutes", "@RequiresPrivilege(\"test:<action>\") or @PublicEndpoint");
        assertThat(r.output()).doesNotContain("Started GuardApps");
    }

    @Test
    void aServiceWithoutAServiceNameExitsNonZero() throws Exception {
        Run r = run("good", "--osmosis.auth.service=");
        assertThat(r.exitCode()).as(r.output()).isNotZero();
        assertThat(r.output()).contains("APPLICATION FAILED TO START", "osmosis.auth.service is not set");
    }

    @Test
    void aServiceThatDeclaresEverythingStartsAndExitsCleanly() throws Exception {
        Run r = run("good");
        assertThat(r.output()).contains("Started GuardApps");
        assertThat(r.exitCode()).as(r.output()).isZero();
    }
}
