package eu.osmosis.auth.core;

/**
 * Stops a service from starting because its access rules are incomplete or wrong. There is no setting
 * that skips this: a build that would leave an endpoint without a declared privilege never runs, so the
 * deployer's health check never switches to it.
 */
public class AuthCoreStartupException extends IllegalStateException {

    private final String description;
    private final String action;

    public AuthCoreStartupException(String description, String action) {
        super(description + " " + action);
        this.description = description;
        this.action = action;
    }

    public String description() {
        return description;
    }

    public String action() {
        return action;
    }
}
