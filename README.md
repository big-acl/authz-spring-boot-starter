# AuthZ Spring Boot Starter

[![Maven Central](https://img.shields.io/maven-central/v/com.bigacl/authz-spring-boot-starter.svg)](https://search.maven.org/artifact/com.bigacl/authz-spring-boot-starter)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Java](https://img.shields.io/badge/Java-17%2B-blue)](https://openjdk.java.net/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-4.x-green)](https://spring.io/projects/spring-boot)

A **Policy Enforcement Point (PEP)** library for Spring Boot applications that provides fine-grained access control through Spring Security's method security (`@PreAuthorize`, `@PostAuthorize`).

## What is a PEP?

In the context of authorization architectures, a **Policy Enforcement Point (PEP)** is the component that intercepts access requests and enforces authorization decisions. This library acts as the PEP by:

1. Intercepting method calls annotated with `@PreAuthorize("hasPermission(...)")`
2. Building authorization requests with subject, resource, action, and context
3. Sending requests to a **Policy Decision Point (PDP)** for evaluation
4. Enforcing the decision (permit or deny)

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│   Client    │────▶│     PEP     │────▶│     PDP     │
│             │     │  (This lib) │     │ (OPA/AVP/..)│
└─────────────┘     └─────────────┘     └─────────────┘
                           │
                           ▼
                    ┌─────────────┐
                    │  Your App   │
                    │  (Service)  │
                    └─────────────┘
```

## Features

- **Spring Security Integration**: Seamless integration with `hasPermission()` expressions
- **Multiple PDP Support**:
  - [Open Policy Agent (OPA)](https://www.openpolicyagent.org/)
  - [Amazon Verified Permissions (AVP)](https://aws.amazon.com/verified-permissions/)
  - Any [OpenID AuthZEN](https://openid.net/specs/authorization-api-1_0.html) compliant PDP
- **Caching**: Built-in caching with configurable TTL using Caffeine
- **Extensible**: Custom subject resolvers, resource converters, and context providers
- **Spring Boot Auto-configuration**: Zero-config setup with sensible defaults
- **Fail-safe Options**: Configure fail-open or fail-closed behavior

## Quick Start

### 1. Add Dependencies

```xml
<dependency>
    <groupId>com.bigacl</groupId>
    <artifactId>authz-spring-boot-starter</artifactId>
    <version>0.2.0</version>
</dependency>

<!-- Choose your PDP connector -->
<dependency>
    <groupId>com.bigacl</groupId>
    <artifactId>authz-pdp-opa</artifactId>
    <version>0.2.0</version>
</dependency>
```

### 2. Configure Your PDP

```yaml
# application.yml
authz:
  enabled: true
  pdp:
    type: opa
    opa:
      url: http://localhost:8181
      policy-path: /v1/data/authz/allow
```

### 3. Enable Method Security

```java
@Configuration
@EnableMethodSecurity
public class SecurityConfig {
    // The PermissionEvaluator is auto-configured
}
```

### 4. Use in Your Services

```java
@Service
public class DocumentService {

    @PreAuthorize("hasPermission(#id, 'Document', 'read')")
    public Document getDocument(String id) {
        return documentRepository.findById(id);
    }

    @PreAuthorize("hasPermission(#document, 'write')")
    public Document updateDocument(Document document) {
        return documentRepository.save(document);
    }

    @PostAuthorize("hasPermission(returnObject, 'read')")
    public Document findDocument(String query) {
        return documentRepository.search(query);
    }
}
```

## hasPermission() Variants

Spring Security's `hasPermission()` has two signatures:

### Object-based

```java
// hasPermission(targetDomainObject, permission)
@PreAuthorize("hasPermission(#document, 'write')")
public void updateDocument(Document document) { }

@PostAuthorize("hasPermission(returnObject, 'read')")
public Document getDocument(String id) { }
```

The `targetDomainObject` is converted to a `Resource` using registered `ResourceConverter` beans. When no converter supports the object, the resource type is the simple class name and the id is read from `getId()` (or an `id` field, then `toString()`); no properties are sent.

### ID-based

```java
// hasPermission(targetId, targetType, permission)
@PreAuthorize("hasPermission(#id, 'Document', 'read')")
public Document getDocument(String id) { }

@PreAuthorize("hasPermission(#id, 'Document', 'delete')")
public void deleteDocument(String id) { }
```

The resource is built from the type and id only: it carries no properties. Use the object-based variant with a `ResourceConverter` when the policy needs resource attributes.

### When the PDP is not called

Access is denied without contacting the PDP when the caller is not authenticated, when the target object is `null` (object-based variant) or when the target type is `null` (ID-based variant). An exception raised while building or evaluating the request is handled according to `authz.fail-closed`.

## Configuration Reference

### Core Configuration

```yaml
authz:
  # Enable/disable AuthZ (default: true)
  enabled: true

  # Behavior when PDP is unavailable (default: true = deny)
  fail-closed: true

  # Subject configuration
  subject:
    default-type: user

  # Cache configuration
  cache:
    enabled: true
    ttl: 5m
    max-size: 10000
    ignored-context-keys: timestamp, correlation_id  # context keys left out of the cache key

  # PDP configuration
  pdp:
    type: opa  # opa, avp, or authzen
```

### Open Policy Agent (OPA)

```yaml
authz:
  pdp:
    type: opa
    opa:
      url: http://localhost:8181
      policy-path: /v1/data/authz/allow
      auth-token: ${OPA_TOKEN:}  # Optional Bearer token
      timeout: 5s
```

**Sample OPA Policy:**

```rego
package authz

import future.keywords.if
import future.keywords.in

default allow := false

# Allow admins everything
allow if {
    "ROLE_ADMIN" in input.subject.roles
}

# Allow users to read their own documents
allow if {
    input.action.name == "read"
    input.resource.type == "Document"
    input.resource.owner_id == input.subject.id
}

# Allow users to read non-confidential documents
allow if {
    input.action.name == "read"
    input.resource.type == "Document"
    not input.resource.confidential
}
```

Subject, resource and action properties are flattened into the OPA input: a resource property `owner_id` is read as `input.resource.owner_id`. See [What the PDP Receives](#what-the-pdp-receives).

### Amazon Verified Permissions (AVP)

```yaml
authz:
  pdp:
    type: avp
    avp:
      policy-store-id: ${AVP_POLICY_STORE_ID}
      region: ${AWS_REGION:us-east-1}
```

AWS credentials are resolved using the default credential provider chain.

### OpenID AuthZEN

```yaml
authz:
  pdp:
    type: authzen
    authzen:
      base-url: https://your-pdp.example.com
      access-evaluation-path: /access/v1/evaluation
      access-evaluations-path: /access/v1/evaluations
      auth-token: ${AUTHZEN_TOKEN:}
      timeout: 5s
```

## Data Model

The library uses a data model aligned with the OpenID AuthZEN specification:

### Subject

Represents the user or service requesting access.

```java
Subject subject = Subject.builder()
    .type("user")
    .id("alice")
    .property("email", "alice@example.com")
    .property("roles", List.of("ROLE_USER", "ROLE_ADMIN"))
    .property("department", "Engineering")
    .build();
```

Unless you provide your own `SubjectResolver`, the subject is derived from the Spring Security `Authentication`:

| Field | Default | With a JWT (`JwtAuthenticationToken`) |
|---|---|---|
| `type` | `authz.subject.default-type` (`user`) | `sub_type` claim if present |
| `id` | `Authentication.getName()` | `sub` claim |
| `properties.roles` | granted authorities (e.g. `ROLE_USER`) | same |
| other properties | `principal_class` | `email`, `name`, `preferred_username`, `groups`, `tenant_id`, `org_id` claims when present |

JWT support is active when `spring-security-oauth2-resource-server` is on the classpath.

### Resource

Represents the target of the access request.

```java
Resource resource = Resource.builder()
    .type("Document")
    .id("doc-123")
    .property("owner_id", "alice")
    .property("confidential", true)
    .build();
```

### Action

Represents the operation being performed.

```java
Action action = Action.builder()
    .name("read")
    .property("fields", List.of("title", "content"))
    .build();
```

### Context

Additional environmental information for evaluation.

```java
AuthzContext context = AuthzContext.builder()
    .value("client_ip", "192.168.1.100")
    .value("request_uri", "/api/documents/123")
    .build();
```

### What the PDP Receives

Each connector maps the model to its PDP's own format:

| | OPA | AVP | AuthZEN |
|---|---|---|---|
| Subject | `input.subject.type`, `input.subject.id` | principal `entityType` / `entityId` | `subject.type`, `subject.id` |
| Resource | `input.resource.type`, `input.resource.id` | resource `entityType` / `entityId` | `resource.type`, `resource.id` |
| Action | `input.action.name` | action id, with action type `Action` | `action.name` |
| Properties | flattened next to `type` / `id` (e.g. `input.resource.owner_id`) | **not sent** | `subject.properties`, `resource.properties`, `action.properties` |
| Context | `input.context` | request context | `context` |

With AVP, subject, resource and action properties are not transmitted: Cedar policies can only rely on entity identifiers and the context.

## Extension Points

### Custom Subject Resolver

Extract subject information from your authentication:

```java
@Component
public class CustomSubjectResolver implements SubjectResolver {

    @Override
    public Subject resolve(Authentication authentication) {
        MyUserDetails user = (MyUserDetails) authentication.getPrincipal();

        return Subject.builder()
            .type("user")
            .id(user.getId())
            .property("email", user.getEmail())
            .property("roles", user.getRoles())
            .property("tenant_id", user.getTenantId())
            .build();
    }
}
```

### Custom Resource Converter

Convert domain objects to resources:

```java
@Component
public class DocumentResourceConverter implements ResourceConverter {

    @Override
    public Resource convert(Object domainObject) {
        Document doc = (Document) domainObject;

        return Resource.builder()
            .type("Document")
            .id(doc.getId())
            .property("owner_id", doc.getOwnerId())
            .property("department", doc.getDepartment())
            .property("confidential", doc.isConfidential())
            .build();
    }

    @Override
    public boolean supports(Class<?> clazz) {
        return Document.class.isAssignableFrom(clazz);
    }

    @Override
    public int getPriority() {
        return 100; // Higher priority = used first
    }
}
```

### Custom Context Provider

Add custom context to authorization requests:

```java
@Component
public class CustomContextProvider implements AuthzContextProvider {

    @Override
    public AuthzContext provide() {
        HttpServletRequest request = getCurrentRequest();

        return AuthzContext.builder()
            .value("client_ip", request.getRemoteAddr())
            .value("user_agent", request.getHeader("User-Agent"))
            .value("tenant_id", request.getHeader("X-Tenant-ID"))
            .build();
    }
}
```

If you add values that change on every call (timestamps, request ids) and rely on caching, list their keys in `authz.cache.ignored-context-keys`: see [Caching](#caching).

## Caching

The library includes built-in caching using Caffeine:

```yaml
authz:
  cache:
    enabled: true
    ttl: 5m        # Time-to-live for cache entries
    max-size: 10000 # Maximum number of cached decisions
```

The cache key is made of the subject, the resource, the action and the context values. A cached decision is reused only when all of them are identical.

Context keys that change on every request would prevent any cache hit, so they can be left out of the key. By default `timestamp` and `correlation_id` (both set by the default `AuthzContextProvider`) are ignored:

```yaml
authz:
  cache:
    ignored-context-keys: timestamp, correlation_id
```

A decision served from the cache was computed with the ignored values of the first request: do not cache, or use a short TTL, if your policies depend on them (time-based rules, for instance).

### Cache Invalidation

You can invalidate cache entries programmatically:

```java
@Autowired
private AuthzCacheProvider cacheProvider;

// Invalidate all decisions for a user
cacheProvider.invalidateBySubject("user", "alice");

// Invalidate all decisions for a resource
cacheProvider.invalidateByResource("Document", "doc-123");

// Invalidate all cache entries
cacheProvider.invalidateAll();
```

### Cache Statistics

```java
AuthzCacheProvider.CacheStatistics stats = cacheProvider.getStatistics();
System.out.println("Hit rate: " + stats.hitRate());
System.out.println("Hit count: " + stats.hitCount());
System.out.println("Miss count: " + stats.missCount());
System.out.println("Size: " + stats.size());
```

## Sample Application

A complete sample application is included in the `authz-sample-app` module.

### Running with OPA

```bash
# Build and install the modules (from the repository root)
./mvnw clean install

# Start OPA with the sample policy
docker compose -f authz-sample-app/docker/docker-compose.yml up -d opa

# Run the application
./mvnw -pl authz-sample-app spring-boot:run -Dspring-boot.run.profiles=opa
```

### Testing

```bash
# As alice (admin) - should succeed
curl -u alice:password http://localhost:8080/api/documents/doc-001

# As bob (user) - permitted or denied by the OPA policy
curl -u bob:password http://localhost:8080/api/documents/doc-002

# Create a document
curl -u alice:password -X POST \
  -H "Content-Type: application/json" \
  -d '{"title":"New Doc","content":"Content"}' \
  http://localhost:8080/api/documents
```

## Module Structure

```
authz-spring-boot-starter/
├── authz-core                      # Core models and interfaces
├── authz-spring-boot-autoconfigure # Spring Boot auto-configuration
├── authz-spring-boot-starter       # Starter (aggregates dependencies)
├── authz-pdp-opa                   # Open Policy Agent connector
├── authz-pdp-avp                   # Amazon Verified Permissions connector
├── authz-pdp-authzen               # OpenID AuthZEN connector
└── authz-sample-app                # Sample application
```

## Building from Source

```bash
# Clone the repository
git clone https://github.com/big-acl/authz-spring-boot-starter.git
cd authz-spring-boot-starter

# Build
./mvnw clean install

# Run tests
./mvnw test
```

## Requirements

- Java 17 or higher
- Spring Boot 4.1.x
- Spring Security 7.x

## Contributing

Contributions are welcome! Please read our [Contributing Guide](CONTRIBUTING.md) for details.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- [Spring Security](https://spring.io/projects/spring-security) for the excellent security framework
- [Open Policy Agent](https://www.openpolicyagent.org/) for the policy engine
- [OpenID AuthZEN](https://openid.net/wg/authzen/) for the authorization API specification
- [Amazon Verified Permissions](https://aws.amazon.com/verified-permissions/) for the managed authorization service

## Support

- [GitHub Issues](https://github.com/big-acl/authz-spring-boot-starter/issues) - Bug reports and feature requests
- [Discussions](https://github.com/big-acl/authz-spring-boot-starter/discussions) - Questions and community support
