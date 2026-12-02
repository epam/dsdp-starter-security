/*
 * Copyright 2026 EPAM Systems.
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

import com.epam.digital.data.platform.starter.security.dto.JwtClaimsDto;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;

@ExtendWith(MockitoExtension.class)
class JwtSecurityContextUtilsTest {

  private final JwtSecurityContextUtils jwtSecurityContextUtils = new JwtSecurityContextUtils();

  @AfterEach
  void tearDown() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void shouldReturnJwtClaimsDtoWhenAuthenticationExists() {
    var claimsDto = new JwtClaimsDto();
    claimsDto.setSubject("test-user-id");
    claimsDto.setPreferredUsername("testuser");
    setSecurityContextWithDetails(claimsDto);

    var result = jwtSecurityContextUtils.getJwtClaimsDto();

    assertThat(result).isPresent()
        .contains(claimsDto);
    assertThat(result.get().getSubject()).isEqualTo("test-user-id");
  }

  @Test
  void shouldReturnEmptyWhenAuthenticationHasNoDetails() {
    setSecurityContextWithDetails(null);

    var result = jwtSecurityContextUtils.getJwtClaimsDto();

    assertThat(result).isEmpty();
  }

  @Test
  void shouldReturnKeycloakUserIdWhenClaimsExists() {
    var userId = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
    var claimsDto = new JwtClaimsDto();
    claimsDto.setSubject(userId);
    setSecurityContextWithDetails(claimsDto);

    var result = jwtSecurityContextUtils.getKeycloakUserId();

    assertThat(result).isPresent()
        .contains(userId);
  }

  @Test
  void shouldReturnEmptyKeycloakUserIdWhenClaimsNotFound() {
    setSecurityContextWithDetails(null);

    var result = jwtSecurityContextUtils.getKeycloakUserId();

    assertThat(result).isEmpty();
  }

  @Test
  void shouldReturnEmptyKeycloakUserIdWhenSubjectIsNull() {
    var claimsDto = new JwtClaimsDto();
    claimsDto.setSubject(null);
    setSecurityContextWithDetails(claimsDto);

    var result = jwtSecurityContextUtils.getKeycloakUserId();

    assertThat(result).isEmpty();
  }

  private void setSecurityContextWithDetails(Object details) {
    var authentication = new TestingAuthenticationToken("principal", "credentials");
    authentication.setDetails(details);
    var securityContext = new SecurityContextImpl(authentication);
    SecurityContextHolder.setContext(securityContext);
  }
}