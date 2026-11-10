package eu.osmosis.version.core;

/**
 * Stands in for version-core's {@code /version} controller, which auth-core knows by this exact name
 * (version-core cannot depend on auth-core). Only {@code EndpointRulesTest} uses it; nothing scans it.
 */
public class VersionController {
    public String version() {
        return "test";
    }
}
