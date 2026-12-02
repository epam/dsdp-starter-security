/*
 * Copyright 2021 EPAM Systems.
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

package com.epam.digital.data.platform.starter.security.jwt;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;
import tools.jackson.databind.json.JsonMapper;

/**
 * Unit tests for {@link TokenProvider}.
 *
 * <p>JWTs are generated programmatically using nimbus-jose-jwt with a test HMAC-SHA256 key, so
 * the tests never depend on static, expired token files.
 */
@ExtendWith(MockitoExtension.class)
class TokenProviderTest {

  /** 32-byte secret required by HMAC-SHA256 signer. */
  private static final byte[] TEST_SECRET = "test-secret-key-32-bytes-long!!!".getBytes();

  private final TokenProvider tokenProvider = new TokenProvider(
      new TokenParser(JsonMapper.builder().build()));

  /**
   * Builds a signed HS256 JWT from the given claims set.
   *
   * @param claimsSet the JWT payload
   * @return serialized compact JWT string
   * @throws JOSEException if signing fails
   */
  private String buildJwt(JWTClaimsSet claimsSet) throws JOSEException {
    var header = new JWSHeader(JWSAlgorithm.HS256);
    var signedJwt = new SignedJWT(header, claimsSet);
    signedJwt.sign(new MACSigner(TEST_SECRET));
    return signedJwt.serialize();
  }

  @Test
  void shouldCreateAuthenticationBasedOnJwtToken() throws JOSEException {
    var realmAccess = Map.of("roles", List.of("officer", "offline_access"));
    var claimsSet = new JWTClaimsSet.Builder()
        .subject("7004ebde-68cf-4e25-bb76-b1642a3814e5")
        .issueTime(new Date())
        .expirationTime(new Date(System.currentTimeMillis() + 3_600_000))
        .claim("preferred_username", "testuser")
        .claim("realm_access", realmAccess)
        .build();

    var token = buildJwt(claimsSet);
    var authentication = tokenProvider.getAuthentication(token);

    assertThat(authentication).isNotNull();
    assertThat(authentication.getName()).isEqualTo("testuser");
    assertThat(authentication.getAuthorities()).isNotEmpty();
    assertThat(authentication.getAuthorities())
        .anyMatch(a -> "officer".equals(a.getAuthority()));
  }

  @Test
  void shouldCreateAuthenticationWithoutAuthorities() throws JOSEException {
    var claimsSet = new JWTClaimsSet.Builder()
        .subject("test@example.com")
        .issueTime(new Date())
        .expirationTime(new Date(System.currentTimeMillis() + 3_600_000))
        .claim("preferred_username", "Johnny")
        .build();

    var token = buildJwt(claimsSet);
    var authentication = tokenProvider.getAuthentication(token);

    assertThat(authentication.getAuthorities()).isEmpty();
  }
}
