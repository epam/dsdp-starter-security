# AGENTS.md — ddm-starter-security

> Global code style, Javadoc rules, environment config policy, Git conventions,
> and prohibited operations are defined in the [Global CLAUDE.md](../CLAUDE.md).
> This file covers only what is specific to this library.

## Build & Test Commands

```shell
# Full build: compile + unit tests + integration tests
mvn verify

# Build without tests
mvn package -DskipTests

# Unit tests only
mvn test

# Integration tests only
mvn failsafe:integration-test

# Run a single unit test class
mvn test -Dtest=TokenParserTest

# Run a single unit test method
mvn test -Dtest=TokenParserTest#shouldParseOfficerRoles

# Run a single integration test class
mvn failsafe:integration-test -Dit.test=WebSecurityConfigIT
```

> **Note**: There is no Checkstyle, SpotBugs, or JaCoCo plugin configured in `pom.xml`.
> Do **not** run `mvn checkstyle:check` — it will fail.

## Architecture

This is a **single-module Spring Boot auto-configuration starter library** — it is not a
runnable application. Consumer services declare it as a Maven dependency and get JWT-based
Spring Security wired automatically.

**Module structure:**

| Package | Purpose |
|---|---|
| `annotation/` | Meta-annotations wrapping `@PreAuthorize` for role-based access (`@PreAuthorizeOfficer`, `@PreAuthorizeCitizen`, `@PreAuthorizeAnySystemRole`) |
| `config/` | `SecurityProperties` (`platform.security.*`) and `Whitelist` value object |
| `csrf/` | Optional HMAC-SHA256 CSRF token repository (`HmacCsrfTokenRepository`) and utility |
| `dto/` | `JwtClaimsDto`, `RolesDto`, `ErrorRestResponseDto`; enums `KeycloakPlatformRole`, `SubjectType` |
| `exception/` | `JwtParsingException` (unchecked wrapper for JWT parse failures) |
| `jwt/` | Core security components: filter, token parser/provider, context utilities, entry point, access denied handler, configurer adapter |

**Auto-configuration entry points** (`META-INF/spring/...AutoConfiguration.imports`):
- `PlatformSecurityAutoConfiguration` — activated when `platform.security.enabled=true` (default)
- `PermitAllSecurityAutoConfiguration` — activated when `platform.security.enabled=false`

**JWT request flow:**

```
HTTP Request
  → JwtAuthenticationFilter (OncePerRequestFilter, runs BEFORE CsrfFilter)
      reads header: x-access-token
      → TokenProvider.getAuthentication(jwt)
          → TokenParser.parseClaims(jwt)   (nimbus-jose-jwt SignedJWT.parse, no signature verification)
          → UsernamePasswordAuthenticationToken(
                principal   = User(preferredUsername),
                credentials = raw JWT string,
                authorities = realm_access.roles → SimpleGrantedAuthority,
                details     = JwtClaimsDto
            )
      → SecurityContextHolder.getContext().setAuthentication(...)
  → Spring Security filter chain (method security via @PreAuthorize evaluated here)
  → 401 via DefaultAuthenticationEntryPoint  → JSON ErrorRestResponseDto
  → 403 via DefaultAccessDeniedHandler       → JSON ErrorRestResponseDto
```

**Key design patterns:**

- **Extension point**: `DdmSecurityConfigurerAdapter` (abstract, extends
  `SecurityConfigurerAdapter<DefaultSecurityFilterChain, HttpSecurity>`). Consumer services
  provide a `@Bean` implementation to add custom HTTP security rules via
  `http.with(adapter, Customizer.withDefaults())`.
- **Whitelist**: `SecurityProperties.whitelist` (Ant patterns). Defaults:
  `/swagger`, `/v3/api-docs/**`, `/swagger-ui/**`, `/actuator/health/**`, `/actuator/prometheus`.
  Whitelisted paths bypass `JwtAuthenticationFilter` (`shouldNotFilter`) and the
  `WebSecurityCustomizer` ignores them too.
- **CSRF**: Off by default (`platform.security.csrf.enabled=false`). When enabled, uses
  `HmacCsrfTokenRepository` if `CSRF_SECRET` env var is set (HMAC-SHA256 tokens bound to
  the Keycloak session ID), or `CookieCsrfTokenRepository.withHttpOnlyFalse()` otherwise.
  Cookie name: `XSRF-TOKEN`, header name: `X-XSRF-TOKEN`.
- **Permit-all mode**: `platform.security.enabled=false` activates
  `PermitAllWebSecurityConfig` (all requests `.permitAll()`, CSRF disabled) — for dev/test.
- **Session**: Always `STATELESS`. An empty `InMemoryUserDetailsManager` is registered to
  suppress `UserDetailsServiceAutoConfiguration`.

## Security Configuration

| Property | Type | Default | Description |
|---|---|---|---|
| `platform.security.enabled` | `boolean` | `true` | Enable/disable full JWT security |
| `platform.security.whitelist` | `List<String>` | see above | Ant patterns that skip JWT auth |
| `platform.security.csrf.enabled` | `boolean` | `false` | Enable CSRF protection |
| `CSRF_SECRET` | env var | `null` | If set + CSRF enabled → uses HMAC token repository |

**JWT header**: `x-access-token` (not `Authorization: Bearer`).

**Disable security in tests**: set property `platform.security.enabled=false` via
`@TestPropertySource(properties = {"platform.security.enabled=false"})` or
`WebApplicationContextRunner.withPropertyValues("platform.security.enabled=false")`.

## Testing Conventions

**Unit tests**: `src/test/java/`, named `*Test.java`.
- JUnit 5 + Mockito (`@ExtendWith(MockitoExtension.class)`), no Spring context.
- Objects are instantiated directly: `new TokenParser(new JsonMapper())`.
- Assertions via AssertJ (`assertThat`, `assertThatThrownBy`).
- `@AfterEach` must call `SecurityContextHolder.clearContext()` when a test mutates the
  security context.
- Test JWTs are loaded from classpath resources under `src/test/resources/json/`:
  `officerAccessToken.json`, `citizenAccessToken.json`, `simpleAccessToken.json`, etc.
  Load with `getClass().getResourceAsStream("/json/officerAccessToken.json").readAllBytes()`.

**Integration tests**: `src/it/java/`, named `*IT.java`.
- `@SpringBootTest` + `MockMvc` (via `MockMvcAutoConfiguration`).
- Define the test application context via an inner `@Configuration` + `@Import` class;
  no separate `@SpringBootApplication` main class is needed.
- Declare test endpoints with an inner `@RestController` annotated with the security
  meta-annotations under test.
- Pass JWT as `x-access-token` header; assert HTTP status codes and deserialize
  `ErrorRestResponseDto` from JSON response body.
- Inject env-var properties: `@TestPropertySource(properties = {"CSRF_SECRET=test-secret"})`.
- Exclude unwanted auto-configs:
  `@SpringBootApplication(exclude = {PermitAllSecurityAutoConfiguration.class})`.

**Coverage**: No JaCoCo threshold is enforced in `pom.xml`. Sonar excludes `dto/**`,
`WebSecurityConfig.java`, and `DdmSecurityConfigurerAdapter.java` from coverage reporting.

## Code Style

**Language & framework:**
- Java 21, Spring Boot 4.1.
- Base package: `com.epam.digital.data.platform.starter.security`.

**Lombok**: use `@Slf4j`, `@RequiredArgsConstructor`, `@Data`, `@Builder`,
`@Getter`/`@Setter`, `@AllArgsConstructor`, `@NoArgsConstructor` as appropriate.
Prefer `@RequiredArgsConstructor` for constructor injection. When `@Value` fields are
mixed in, write the constructor manually.

**Javadoc**: Required on all classes, interfaces, and public/package-private methods.
Use `/** */` blocks with `@param`, `@return`, `@throws`. Use `{@link}`, `{@code}`.
Never use `//` to describe what a class or method does — reserve `//` for short
clarifications inside method bodies.

**Apache 2.0 license header**: every source file must include it (existing files show
the exact format — copy from any existing class).

**Imports**: always use short class names; never use fully-qualified names inline in code.
Add the import instead.

**Indentation**: 2 spaces. Max line length: 120 characters.

**Naming**:
- Classes: `PascalCase`
- Methods / variables: `camelCase`
- Constants: `UPPER_SNAKE_CASE`
- Packages: `lowercase`

**Error handling**:
- Wrap checked exceptions (JWT parse, JSON) in `JwtParsingException` (unchecked).
- Log parse failures at `trace` level before rethrowing.
- Return structured `ErrorRestResponseDto` (JSON) from entry point and access-denied handler.

**Static utility classes**: private constructor, all-static methods (see `CsrfUtil`).

**`@SuppressWarnings`**: always accompany with a `/** FalsePositive — <reason> */` Javadoc
comment explaining why the suppression is legitimate.

**Environment-specific config**: never hardcode defaults for URLs, secrets, or service
addresses in Java code or `application.yaml` placeholders. Use `${ENV_VAR}` without
`:default`. Exception: `application-local.yaml` / `application-test.yaml`.
