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

package com.epam.digital.data.platform.starter.security.csrf;

import com.epam.digital.data.platform.starter.security.dto.JwtClaimsDto;
import com.epam.digital.data.platform.starter.security.jwt.JwtSecurityContextUtils;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.Base64;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class HmacCsrfTokenRepositoryTest {

  private static final String REMOVED_ATTRIBUTE_NAME =
      "org.springframework.security.web.csrf.CookieCsrfTokenRepository.REMOVED";
  private static final String SECRET = "secret";
  private static final String SESSION_ID = "session-id";

  private final JwtSecurityContextUtils jwtSecurityContextUtils = mock(JwtSecurityContextUtils.class);
  private final HmacCsrfTokenRepository repository =
      new HmacCsrfTokenRepository(SECRET, jwtSecurityContextUtils);

  @Test
  void shouldGenerateSignedToken() {
    mockJwtClaimsWithSessionId(SESSION_ID);

    CsrfToken token = repository.generateToken(new MockHttpServletRequest());

    assertThat(token).isNotNull();
    assertThat(token.getHeaderName()).isEqualTo("X-XSRF-TOKEN");
    assertThat(token.getParameterName()).isEqualTo("_csrf");

    // Decode the encoded token
    String[] parts = token.getToken().split("\\.");
    assertThat(parts).hasSize(2);

    assertThat(parts[0]).isNotBlank();
    String random = new String(Base64.getDecoder().decode(parts[0]));
    String message = String.format("%s!%s!%s!%s", SESSION_ID.length(), SESSION_ID, random.length(), Base64.getEncoder().encodeToString(random.getBytes()));
    assertThat(parts[1]).isEqualTo(CsrfUtil.createCsrfToken(SECRET, message));
  }

  @Test
  void shouldGenerateSignedTokenWithoutSessionIdWhenSessionIdIsNull() {
    mockJwtClaimsWithSessionId(null);

    CsrfToken token = repository.generateToken(new MockHttpServletRequest());

    assertThat(token).isNotNull();
    String[] parts = token.getToken().split("\\.");
    assertThat(parts).hasSize(2);

    String random = new String(Base64.getDecoder().decode(parts[0]));
    String message = String.format("%s!%s", random.length(), Base64.getEncoder().encodeToString(random.getBytes()));
    assertThat(parts[1]).isEqualTo(CsrfUtil.createCsrfToken(SECRET, message));
  }

  @Test
  void shouldGenerateSignedTokenWithoutSessionIdWhenSessionIdIsEmpty() {
    mockJwtClaimsWithSessionId("");

    CsrfToken token = repository.generateToken(new MockHttpServletRequest());

    assertThat(token).isNotNull();
    String[] parts = token.getToken().split("\\.");
    assertThat(parts).hasSize(2);

    String random = new String(Base64.getDecoder().decode(parts[0]));
    String message = String.format("%s!%s", random.length(), Base64.getEncoder().encodeToString(random.getBytes()));
    assertThat(parts[1]).isEqualTo(CsrfUtil.createCsrfToken(SECRET, message));
  }

  @Test
  void shouldReturnNullFromGenerateTokenWhenJwtClaimsMissing() {
    mockJwtClaimsAbsent();

    CsrfToken token = repository.generateToken(new MockHttpServletRequest());

    assertThat(token).isNull();
  }

  @Test
  void shouldSaveCookieAndKeepRemovedAttributeUnsetWhenTokenExists() {
    mockJwtClaimsWithSessionId(SESSION_ID);

    MockHttpServletRequest request = new MockHttpServletRequest();
    request.setAttribute(REMOVED_ATTRIBUTE_NAME, Boolean.TRUE);
    MockHttpServletResponse response = new MockHttpServletResponse();

    CsrfToken token = repository.generateToken(request);
    repository.saveToken(token, request, response);

    Cookie cookie = response.getCookie("XSRF-TOKEN");
    assertThat(cookie).isNotNull();
    assertThat(cookie.getValue()).isEqualTo(token.getToken());
    assertThat(cookie.getPath()).isEqualTo("/");
    assertThat(cookie.isHttpOnly()).isFalse();
    assertThat(cookie.getSecure()).isTrue();
    assertThat(cookie.getMaxAge()).isEqualTo(-1);
    assertThat(request.getAttribute(REMOVED_ATTRIBUTE_NAME)).isNull();
  }

  @Test
  void shouldSaveEmptyCookieAndSetRemovedAttributeWhenTokenIsNull() {
    MockHttpServletRequest request = new MockHttpServletRequest();
    MockHttpServletResponse response = new MockHttpServletResponse();

    repository.saveToken(null, request, response);

    Cookie cookie = response.getCookie("XSRF-TOKEN");
    assertThat(cookie).isNotNull();
    assertThat(cookie.getValue()).isEmpty();
    assertThat(request.getAttribute(REMOVED_ATTRIBUTE_NAME)).isEqualTo(Boolean.TRUE);
  }

  @Test
  void shouldLoadTokenWhenCookieContainsValidSignature() {
    mockJwtClaimsWithSessionId(SESSION_ID);

    MockHttpServletRequest request = new MockHttpServletRequest();
    String generatedToken = repository.generateToken(request).getToken();
    request.setCookies(new Cookie("XSRF-TOKEN", generatedToken));

    CsrfToken loadedToken = repository.loadToken(request);

    assertThat(loadedToken).isNotNull();
    assertThat(loadedToken.getToken()).isEqualTo(generatedToken);
    assertThat(loadedToken.getHeaderName()).isEqualTo("X-XSRF-TOKEN");
    assertThat(loadedToken.getParameterName()).isEqualTo("_csrf");
  }

  @Test
  void shouldReturnNullWhenCookieMarkedAsRemoved() {
    MockHttpServletRequest request = new MockHttpServletRequest();
    request.setAttribute(REMOVED_ATTRIBUTE_NAME, Boolean.TRUE);
    request.setCookies(new Cookie("XSRF-TOKEN", "any-token"));

    CsrfToken loadedToken = repository.loadToken(request);

    assertThat(loadedToken).isNull();
  }

  @Test
  void shouldReturnNullWhenCookieIsMissing() {
    CsrfToken loadedToken = repository.loadToken(new MockHttpServletRequest());

    assertThat(loadedToken).isNull();
  }

  @Test
  void shouldReturnNullWhenJwtClaimsAreMissingInLoadToken() {
    mockJwtClaimsAbsent();

    MockHttpServletRequest request = new MockHttpServletRequest();
    request.setCookies(new Cookie("XSRF-TOKEN", "anything.with-signature"));

    CsrfToken loadedToken = repository.loadToken(request);

    assertThat(loadedToken).isNull();
  }

  private void mockJwtClaimsWithSessionId(String sessionId) {
    JwtClaimsDto jwtClaimsDto = new JwtClaimsDto();
    jwtClaimsDto.setSessionId(sessionId);
    when(jwtSecurityContextUtils.getJwtClaimsDto()).thenReturn(Optional.of(jwtClaimsDto));
  }

  private void mockJwtClaimsAbsent() {
    when(jwtSecurityContextUtils.getJwtClaimsDto()).thenReturn(Optional.empty());
  }
}
