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

import com.epam.digital.data.platform.starter.security.dto.JwtClaimsDto;
import java.util.Optional;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

/**
 * Utility component for extracting JWT claims and Keycloak user ID from Spring Security context.
 * Provides convenient access to authentication details stored in {@link SecurityContextHolder}.
 */
@Component
public class JwtSecurityContextUtils {

  /**
   * Retrieves JWT claims DTO from the current security context.
   * The claims are stored as authentication details by {@link TokenProvider}.
   *
   * @return Optional containing JwtClaimsDto if present and valid, empty Optional otherwise
   */
  public Optional<JwtClaimsDto> getJwtClaimsDto() {
    return Optional.ofNullable(SecurityContextHolder.getContext().getAuthentication())
        .map(Authentication::getDetails)
        .filter(JwtClaimsDto.class::isInstance)
        .map(JwtClaimsDto.class::cast);
  }

  /**
   * Retrieves Keycloak user ID (subject) from JWT claims in the current security context.
   * This is the unique identifier of the authenticated user in Keycloak.
   * Useful for audit logging, tracing, and user-specific operations.
   *
   * @return Optional containing Keycloak user ID if present, empty Optional if not authenticated or claims unavailable
   */
  public Optional<String> getKeycloakUserId() {
    return getJwtClaimsDto()
        .map(JwtClaimsDto::getSubject);
  }

  /**
   * Retrieves the preferred username from JWT claims in the current security context.
   *
   * @return Optional containing the username if present, empty Optional if not authenticated or claims unavailable
   */
  public Optional<String> getUserName() {
    return getJwtClaimsDto()
        .map(JwtClaimsDto::getPreferredUsername);
  }

}