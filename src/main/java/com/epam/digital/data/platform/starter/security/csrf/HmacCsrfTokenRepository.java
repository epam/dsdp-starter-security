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
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.csrf.DefaultCsrfToken;
import org.springframework.util.StringUtils;
import org.springframework.web.util.WebUtils;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;

@RequiredArgsConstructor
@NullMarked
public class HmacCsrfTokenRepository implements CsrfTokenRepository {
  private static final String CSRF_TOKEN_REMOVED_ATTRIBUTE_NAME =
      CookieCsrfTokenRepository.class.getName().concat(".REMOVED");

  private static final String HEADER_NAME = "X-XSRF-TOKEN";
  private static final String COOKIE_NAME = "XSRF-TOKEN";
  private static final String PARAMETER_NAME = "_csrf";

  private final String csrfSecret;
  private final JwtSecurityContextUtils jwtSecurityContextUtils;


  @Override
  public CsrfToken generateToken(HttpServletRequest request) {

    JwtClaimsDto jwtClaimsDto = jwtSecurityContextUtils.getJwtClaimsDto().orElse(null);

    if (jwtClaimsDto != null) {
      String random = UUID.randomUUID().toString();
      String sessionId = jwtClaimsDto.getSessionId();
      String message = (sessionId == null || sessionId.isEmpty()) ?
          String.format("%s!%s", random.length(), Base64.getEncoder()
              .encodeToString(random.getBytes(StandardCharsets.UTF_8))) :
          String.format("%s!%s!%s!%s", sessionId.length(), sessionId, random.length(),
              Base64.getEncoder().encodeToString(random.getBytes(StandardCharsets.UTF_8)));
      String signature = CsrfUtil.createCsrfToken(csrfSecret, message);
      String token = String.format("%s.%s",
          Base64.getEncoder().encodeToString(random.getBytes(StandardCharsets.UTF_8)), signature);

      return new DefaultCsrfToken(HEADER_NAME, PARAMETER_NAME, token);
    } else {
      return null;
    }

  }

  @Override
  public void saveToken(@Nullable CsrfToken token, HttpServletRequest request, HttpServletResponse response) {
    String tokenValue = token != null ? token.getToken() : "";
    Cookie cookie = new Cookie(COOKIE_NAME, tokenValue);
    cookie.setPath("/");
    cookie.setHttpOnly(false);
    cookie.setSecure(true);
    cookie.setMaxAge(-1);
    response.addCookie(cookie);

    if (!StringUtils.hasLength(tokenValue)) {
      request.setAttribute(CSRF_TOKEN_REMOVED_ATTRIBUTE_NAME, Boolean.TRUE);
    } else {
      request.removeAttribute(CSRF_TOKEN_REMOVED_ATTRIBUTE_NAME);
    }
  }

  @Override
  public CsrfToken loadToken(HttpServletRequest request) {
    if (Boolean.TRUE.equals(request.getAttribute(CSRF_TOKEN_REMOVED_ATTRIBUTE_NAME))) {
      return null;
    } else {
      Cookie cookie = WebUtils.getCookie(request, COOKIE_NAME);
      if (cookie == null || !StringUtils.hasLength(cookie.getValue())) {
        return null;
      } else {
        JwtClaimsDto jwtClaimsDto = jwtSecurityContextUtils.getJwtClaimsDto().orElse(null);
        if (jwtClaimsDto != null) {
          String token = cookie.getValue();
          String[] parts = token.split("\\.");
          String random = new String(Base64.getDecoder().decode(parts[0]), StandardCharsets.UTF_8);
          String sessionId = jwtClaimsDto.getSessionId();
          String message = (sessionId == null || sessionId.isEmpty()) ?
                String.format("%s!%s", random.length(), parts[0]) :
                String.format("%s!%s!%s!%s", sessionId.length(), sessionId, random.length(), parts[0]);

          String expectedSignature = CsrfUtil.createCsrfToken(csrfSecret, message);
          String expectedToken = String.format("%s.%s", parts[0], expectedSignature);
          return !StringUtils.hasLength(expectedToken) ? null :
              new DefaultCsrfToken(HEADER_NAME, PARAMETER_NAME, expectedToken);
        } else {
          return null;
        }
      }
    }
  }
}
