package eu.osmosis.auth.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * Small services for the start-up check, each with nothing but auto-configuration and the controllers
 * named (no component scan, so the library arrives exactly as it does in a real service). {@link #main}
 * is what {@code GuardProcessTest} starts as a separate Java process, written the way every service's
 * own main method is: a failure to start leaves it as an exception, and so as a non-zero exit code.
 */
public final class GuardApps {

    private GuardApps() {}

    @SpringBootConfiguration
    @EnableAutoConfiguration
    public static class Host {}

    /** Every way of failing the check, in one service. */
    static final Class<?>[] BAD = {
        BadControllers.Bare.class, BadControllers.BothOnMethod.class, BadControllers.BothOnClass.class,
        BadControllers.OtherServicesPrivilege.class, BadControllers.MalformedPrivilege.class,
        BadControllers.EmptyPrivilege.class, BadControllers.Routes.class
    };

    /** A service in which every endpoint says who may use it. */
    static final Class<?>[] GOOD = {WallControllers.Things.class, WallControllers.Lobby.class};

    static Class<?>[] sources(Class<?>... controllers) {
        List<Class<?>> all = new ArrayList<>();
        all.add(Host.class);
        all.addAll(Arrays.asList(controllers));
        return all.toArray(Class<?>[]::new);
    }

    /** {@code main("bad"|"good", springArgs...)}: starts that service, then shuts it down again. */
    public static void main(String[] args) {
        Class<?>[] controllers = "bad".equals(args[0]) ? BAD : GOOD;
        String[] rest = Arrays.copyOfRange(args, 1, args.length);
        ConfigurableApplicationContext context = SpringApplication.run(sources(controllers), rest);
        context.close();
    }
}
