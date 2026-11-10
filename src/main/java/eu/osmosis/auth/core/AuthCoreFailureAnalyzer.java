package eu.osmosis.auth.core;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/** Prints why auth-core refused to start as Spring Boot's "APPLICATION FAILED TO START" report. */
class AuthCoreFailureAnalyzer extends AbstractFailureAnalyzer<AuthCoreStartupException> {

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, AuthCoreStartupException cause) {
        return new FailureAnalysis(cause.description(), cause.action(), cause);
    }
}
