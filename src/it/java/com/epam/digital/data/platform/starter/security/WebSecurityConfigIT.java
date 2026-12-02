/*
 * Copyright 2021-2026 EPAM Systems.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.epam.digital.data.platform.starter.security;

import com.epam.digital.data.platform.starter.security.annotation.PreAuthorizeAnySystemRole;
import com.epam.digital.data.platform.starter.security.annotation.PreAuthorizeCitizen;
import com.epam.digital.data.platform.starter.security.annotation.PreAuthorizeOfficer;
import com.epam.digital.data.platform.starter.security.dto.ErrorRestResponseDto;
import com.epam.digital.data.platform.starter.security.jwt.JwtAuthenticationFilter;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.web.server.autoconfigure.ServerProperties;
import org.springframework.boot.webmvc.test.autoconfigure.MockMvcAutoConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.json.JsonMapper;

import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootApplication(exclude = {PermitAllSecurityAutoConfiguration.class})
@SpringBootTest(classes = {WebSecurityConfigIT.TestConfiguration.class})
@EnableConfigurationProperties(ServerProperties.class)
@TestPropertySource(properties = {
      "CSRF_SECRET=test-secret"
})
class WebSecurityConfigIT {

  /** 32-byte secret required by HMAC-SHA256 signer. */
  private static final byte[] TEST_SECRET = "test-secret-key-32-bytes-long!!!".getBytes();

  @Autowired
  private MockMvc mockMvc;
  @Autowired
  private JsonMapper jsonMapper;

  /**
   * Builds a signed HS256 JWT from the given claims set.
   *
   * @param claimsSet the JWT payload
   * @return serialized compact JWT string
   * @throws JOSEException if signing fails
   */
  private static String buildJwt(JWTClaimsSet claimsSet) throws JOSEException {
    var header = new JWSHeader(JWSAlgorithm.HS256);
    var signedJwt = new SignedJWT(header, claimsSet);
    signedJwt.sign(new MACSigner(TEST_SECRET));
    return signedJwt.serialize();
  }

  @Test
  void shouldReturn200() throws JOSEException {
    var token = buildJwt(new JWTClaimsSet.Builder()
        .subject("test@example.com")
        .issueTime(new Date())
        .expirationTime(new Date(System.currentTimeMillis() + 3_600_000))
        .claim("preferred_username", "Johnny")
        .build());
    var responseBody = performRequestAndExpectStatusAndReturn("/test", token, 200);
    assertThat(responseBody).isNotNull().isEqualTo("test");
  }

  @Test
  void shouldAuthorizeOfficerSuccessfully() throws JOSEException {
    var token = buildJwt(new JWTClaimsSet.Builder()
        .subject("7004ebde-68cf-4e25-bb76-b1642a3814e5")
        .issueTime(new Date())
        .expirationTime(new Date(System.currentTimeMillis() + 3_600_000))
        .claim("preferred_username", "testuser")
        .claim("realm_access", Map.of("roles", List.of("officer")))
        .build());
    var responseBody = performRequestAndExpectStatusAndReturn("/pre-authorized-path-officer", token,
        200);
    assertThat(responseBody).isNotNull().isEqualTo("officer");
  }

  @Test
  void shouldAuthorizeCitizenSuccessfully() throws JOSEException {
    var token = buildJwt(new JWTClaimsSet.Builder()
        .subject("813f3056-ee48-48cc-84ce-b8540b1b97cb")
        .issueTime(new Date())
        .expirationTime(new Date(System.currentTimeMillis() + 3_600_000))
        .claim("preferred_username", "testuser")
        .claim("realm_access", Map.of("roles", List.of("citizen")))
        .build());
    var responseBody = performRequestAndExpectStatusAndReturn("/pre-authorized-path-citizen", token,
        200);
    assertThat(responseBody).isNotNull().isEqualTo("citizen");
  }

  @Test
  void shouldAuthorizeAllSuccessfully() throws JOSEException {
    var officerToken = buildJwt(new JWTClaimsSet.Builder()
        .subject("7004ebde-68cf-4e25-bb76-b1642a3814e5")
        .issueTime(new Date())
        .expirationTime(new Date(System.currentTimeMillis() + 3_600_000))
        .claim("preferred_username", "testuser")
        .claim("realm_access", Map.of("roles", List.of("officer")))
        .build());
    var citizenToken = buildJwt(new JWTClaimsSet.Builder()
        .subject("813f3056-ee48-48cc-84ce-b8540b1b97cb")
        .issueTime(new Date())
        .expirationTime(new Date(System.currentTimeMillis() + 3_600_000))
        .claim("preferred_username", "testuser")
        .claim("realm_access", Map.of("roles", List.of("citizen")))
        .build());

    var responses = Stream.of(officerToken, citizenToken)
        .map(token -> performRequestAndExpectStatusAndReturn("/pre-authorized-path-all", token,
            200))
        .toList();

    assertThat(responses).hasSize(2).contains("all");
  }

  @Test
  void shouldReturn403() throws JOSEException {
    var token = buildJwt(new JWTClaimsSet.Builder()
        .subject("test@example.com")
        .issueTime(new Date())
        .expirationTime(new Date(System.currentTimeMillis() + 3_600_000))
        .claim("preferred_username", "Johnny")
        .build());

    var responseBody = performRequestAndExpectStatusAndReturn("/pre-authorized-path-officer", token,
        403);

    assertThat(responseBody).isNotNull();
    var errorRestResponseDto = jsonMapper.readValue(responseBody, ErrorRestResponseDto.class);
    assertThat(errorRestResponseDto.getCode()).isEqualTo("FORBIDDEN_OPERATION");
    assertThat(errorRestResponseDto.getMessage()).isEqualTo("Access Denied");
  }

  @Test
  void shouldReturn401() throws Exception {
    String responseBody = mockMvc.perform(MockMvcRequestBuilders.get("/test"))
        .andExpect(status().is(401)).andReturn().getResponse().getContentAsString();

    assertThat(responseBody).isNotNull();
    ErrorRestResponseDto errorRestResponseDto = jsonMapper
        .readValue(responseBody, ErrorRestResponseDto.class);
    assertThat(errorRestResponseDto.getCode()).isEqualTo("UNAUTHORIZED");
    assertThat(errorRestResponseDto.getMessage()).isEqualTo("Unauthorized");
  }

  private String performRequestAndExpectStatusAndReturn(String urlTemplate, String token,
      int expectedStatus) {
    try {
      return mockMvc.perform(MockMvcRequestBuilders.get(urlTemplate)
          .header(JwtAuthenticationFilter.AUTHORIZATION_HEADER, token))
          .andExpect(status().is(expectedStatus)).andReturn().getResponse().getContentAsString();
    } catch (Exception e) {
      throw new AssertionError(e);
    }
  }

  @Configuration
  @Import({MockMvcAutoConfiguration.class, JacksonAutoConfiguration.class, PlatformSecurityAutoConfiguration.class})
  protected static class TestConfiguration {

    @RestController
    protected static class TestController {

      @GetMapping("/test")
      public String test() {
        return "test";
      }

      @GetMapping("/pre-authorized-path-officer")
      @PreAuthorizeOfficer
      public String testOfficerAuthority() {
        return "officer";
      }

      @GetMapping("/pre-authorized-path-citizen")
      @PreAuthorizeCitizen
      public String testCitizenAuthority() {
        return "citizen";
      }

      @GetMapping("/pre-authorized-path-all")
      @PreAuthorizeAnySystemRole
      public String testAllAuthority() {
        return "all";
      }
    }
  }
}