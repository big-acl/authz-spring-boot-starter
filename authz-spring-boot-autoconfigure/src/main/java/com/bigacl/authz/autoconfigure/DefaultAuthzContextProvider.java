package com.bigacl.authz.autoconfigure;

import com.bigacl.authz.core.model.AuthzContext;
import com.bigacl.authz.core.resolver.AuthzContextProvider;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * Default implementation of AuthzContextProvider that extracts context
 * from the current HTTP request.
 */
public class DefaultAuthzContextProvider implements AuthzContextProvider {

    @Override
    public AuthzContext provide() {
        HttpServletRequest request = getCurrentRequest();
        return provide(request);
    }

    @Override
    public AuthzContext provide(HttpServletRequest request) {
        Map<String, Object> context = new HashMap<>();

        // Add timestamp
        context.put("timestamp", Instant.now().toString());

        if (request != null) {
            // Request information
            context.put("http_method", request.getMethod());
            context.put("request_uri", request.getRequestURI());
            context.put("query_string", request.getQueryString());

            // Client information
            String clientIp = getClientIp(request);
            if (clientIp != null) {
                context.put("client_ip", clientIp);
            }

            String userAgent = request.getHeader("User-Agent");
            if (userAgent != null) {
                context.put("user_agent", userAgent);
            }

            // Custom headers that might be relevant for authorization
            String tenantHeader = request.getHeader("X-Tenant-ID");
            if (tenantHeader != null) {
                context.put("tenant_id", tenantHeader);
            }

            String correlationId = request.getHeader("X-Correlation-ID");
            if (correlationId != null) {
                context.put("correlation_id", correlationId);
            }
        }

        return AuthzContext.of(context);
    }

    /**
     * Gets the current HTTP request from the request context.
     */
    private HttpServletRequest getCurrentRequest() {
        try {
            ServletRequestAttributes attributes = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
            return attributes != null ? attributes.getRequest() : null;
        } catch (IllegalStateException e) {
            // Not in a request context
            return null;
        }
    }

    /**
     * Extracts the client IP address, considering proxy headers.
     */
    private String getClientIp(HttpServletRequest request) {
        String[] headers = {
                "X-Forwarded-For",
                "X-Real-IP",
                "Proxy-Client-IP",
                "WL-Proxy-Client-IP",
                "HTTP_X_FORWARDED_FOR",
                "HTTP_X_FORWARDED",
                "HTTP_FORWARDED_FOR",
                "HTTP_FORWARDED",
                "HTTP_CLIENT_IP"
        };

        for (String header : headers) {
            String ip = request.getHeader(header);
            if (ip != null && !ip.isEmpty() && !"unknown".equalsIgnoreCase(ip)) {
                // Take the first IP if there are multiple (comma-separated)
                int commaIndex = ip.indexOf(',');
                if (commaIndex > 0) {
                    ip = ip.substring(0, commaIndex).trim();
                }
                return ip;
            }
        }

        return request.getRemoteAddr();
    }
}
