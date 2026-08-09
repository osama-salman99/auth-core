package eu.osmosis.auth.core;

import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.web.filter.ForwardedHeaderFilter;

/**
 * Makes the app see the scheme/host the browser actually used, not the one Caddy used to reach it.
 *
 * <p>Every service in the fleet is bound to 127.0.0.1 and fronted by Caddy, which terminates TLS
 * and proxies onward over plain HTTP. Without this filter {@code request.getRequestURL()} reports
 * {@code http://…}, so any absolute URL the app builds points at the wrong scheme. That bit the SSO
 * wall in {@link SsoSecurityConfig}: an unauthenticated request was redirected to the central login
 * with {@code ?next=http://…}, sending the browser back over plain HTTP after a successful login.
 *
 * <p>Trusting {@code X-Forwarded-*} unconditionally is safe here precisely because nothing but Caddy
 * can reach the port, and Caddy replaces {@code X-Forwarded-Proto} rather than appending to it, so a
 * client cannot forge one.
 */
@Configuration
public class ForwardedHeadersConfig {

    /**
     * Runs ahead of the security chain — the entry point that builds the {@code ?next} URL has to
     * see the rewritten request, not the raw one.
     */
    @Bean
    @ConditionalOnMissingBean(ForwardedHeaderFilter.class)
    FilterRegistrationBean<ForwardedHeaderFilter> forwardedHeaderFilter() {
        FilterRegistrationBean<ForwardedHeaderFilter> registration =
                new FilterRegistrationBean<>(new ForwardedHeaderFilter());
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return registration;
    }
}
