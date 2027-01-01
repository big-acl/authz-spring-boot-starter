package com.bigacl.authz.autoconfigure;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Configuration properties for AuthZ PEP.
 */
@ConfigurationProperties(prefix = "authz")
public class AuthzProperties {

    /**
     * Whether AuthZ is enabled.
     */
    private boolean enabled = true;

    /**
     * The default behavior when PDP is unavailable.
     * If true, access is denied. If false, access is allowed (fail-open).
     */
    private boolean failClosed = true;

    /**
     * PDP configuration.
     */
    private PdpProperties pdp = new PdpProperties();

    /**
     * Cache configuration.
     */
    private CacheProperties cache = new CacheProperties();

    /**
     * Subject configuration.
     */
    private SubjectProperties subject = new SubjectProperties();

    // Getters and setters

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public boolean isFailClosed() {
        return failClosed;
    }

    public void setFailClosed(boolean failClosed) {
        this.failClosed = failClosed;
    }

    public PdpProperties getPdp() {
        return pdp;
    }

    public void setPdp(PdpProperties pdp) {
        this.pdp = pdp;
    }

    public CacheProperties getCache() {
        return cache;
    }

    public void setCache(CacheProperties cache) {
        this.cache = cache;
    }

    public SubjectProperties getSubject() {
        return subject;
    }

    public void setSubject(SubjectProperties subject) {
        this.subject = subject;
    }

    /**
     * PDP configuration properties.
     */
    public static class PdpProperties {

        /**
         * The PDP type to use: opa, avp, authzen.
         */
        private String type;

        /**
         * OPA-specific configuration.
         */
        private OpaProperties opa = new OpaProperties();

        /**
         * AVP-specific configuration.
         */
        private AvpProperties avp = new AvpProperties();

        /**
         * AuthZEN-specific configuration.
         */
        private AuthzenProperties authzen = new AuthzenProperties();

        public String getType() {
            return type;
        }

        public void setType(String type) {
            this.type = type;
        }

        public OpaProperties getOpa() {
            return opa;
        }

        public void setOpa(OpaProperties opa) {
            this.opa = opa;
        }

        public AvpProperties getAvp() {
            return avp;
        }

        public void setAvp(AvpProperties avp) {
            this.avp = avp;
        }

        public AuthzenProperties getAuthzen() {
            return authzen;
        }

        public void setAuthzen(AuthzenProperties authzen) {
            this.authzen = authzen;
        }
    }

    /**
     * OPA configuration properties.
     */
    public static class OpaProperties {

        /**
         * OPA server URL.
         */
        private String url = "http://localhost:8181";

        /**
         * Policy path for evaluation (e.g., /v1/data/authz/allow).
         */
        private String policyPath = "/v1/data/authz/allow";

        /**
         * Bearer token for authentication.
         */
        private String authToken;

        /**
         * Request timeout.
         */
        private Duration timeout = Duration.ofSeconds(5);

        public String getUrl() {
            return url;
        }

        public void setUrl(String url) {
            this.url = url;
        }

        public String getPolicyPath() {
            return policyPath;
        }

        public void setPolicyPath(String policyPath) {
            this.policyPath = policyPath;
        }

        public String getAuthToken() {
            return authToken;
        }

        public void setAuthToken(String authToken) {
            this.authToken = authToken;
        }

        public Duration getTimeout() {
            return timeout;
        }

        public void setTimeout(Duration timeout) {
            this.timeout = timeout;
        }
    }

    /**
     * Amazon Verified Permissions configuration properties.
     */
    public static class AvpProperties {

        /**
         * Policy store ID.
         */
        private String policyStoreId;

        /**
         * AWS region.
         */
        private String region;

        public String getPolicyStoreId() {
            return policyStoreId;
        }

        public void setPolicyStoreId(String policyStoreId) {
            this.policyStoreId = policyStoreId;
        }

        public String getRegion() {
            return region;
        }

        public void setRegion(String region) {
            this.region = region;
        }
    }

    /**
     * AuthZEN configuration properties.
     */
    public static class AuthzenProperties {

        /**
         * PDP base URL.
         */
        private String baseUrl;

        /**
         * Access evaluation endpoint path.
         */
        private String accessEvaluationPath = "/access/v1/evaluation";

        /**
         * Batch evaluation endpoint path.
         */
        private String accessEvaluationsPath = "/access/v1/evaluations";

        /**
         * Bearer token for authentication.
         */
        private String authToken;

        /**
         * Request timeout.
         */
        private Duration timeout = Duration.ofSeconds(5);

        public String getBaseUrl() {
            return baseUrl;
        }

        public void setBaseUrl(String baseUrl) {
            this.baseUrl = baseUrl;
        }

        public String getAccessEvaluationPath() {
            return accessEvaluationPath;
        }

        public void setAccessEvaluationPath(String accessEvaluationPath) {
            this.accessEvaluationPath = accessEvaluationPath;
        }

        public String getAccessEvaluationsPath() {
            return accessEvaluationsPath;
        }

        public void setAccessEvaluationsPath(String accessEvaluationsPath) {
            this.accessEvaluationsPath = accessEvaluationsPath;
        }

        public String getAuthToken() {
            return authToken;
        }

        public void setAuthToken(String authToken) {
            this.authToken = authToken;
        }

        public Duration getTimeout() {
            return timeout;
        }

        public void setTimeout(Duration timeout) {
            this.timeout = timeout;
        }
    }

    /**
     * Cache configuration properties.
     */
    public static class CacheProperties {

        /**
         * Whether caching is enabled.
         */
        private boolean enabled = true;

        /**
         * Time-to-live for cache entries.
         */
        private Duration ttl = Duration.ofMinutes(5);

        /**
         * Maximum number of cache entries.
         */
        private long maxSize = 10000;

        /**
         * Context keys left out of the cache key. Use it for values that change on every
         * request and would otherwise prevent any cache hit.
         */
        private Set<String> ignoredContextKeys = new LinkedHashSet<>(Set.of("timestamp", "correlation_id"));

        public Set<String> getIgnoredContextKeys() {
            return ignoredContextKeys;
        }

        public void setIgnoredContextKeys(Set<String> ignoredContextKeys) {
            this.ignoredContextKeys = ignoredContextKeys;
        }

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public Duration getTtl() {
            return ttl;
        }

        public void setTtl(Duration ttl) {
            this.ttl = ttl;
        }

        public long getMaxSize() {
            return maxSize;
        }

        public void setMaxSize(long maxSize) {
            this.maxSize = maxSize;
        }
    }

    /**
     * Subject configuration properties.
     */
    public static class SubjectProperties {

        /**
         * Default subject type.
         */
        private String defaultType = "user";

        public String getDefaultType() {
            return defaultType;
        }

        public void setDefaultType(String defaultType) {
            this.defaultType = defaultType;
        }
    }
}
