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

import com.epam.digital.data.platform.starter.security.dto.JwtClaimsDto;
import com.epam.digital.data.platform.starter.security.exception.JwtParsingException;
import com.nimbusds.jwt.SignedJWT;
import java.text.ParseException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/**
 * Component that is used for parsing {@link JwtClaimsDto} from string JWT token
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class TokenParser {

  private final JsonMapper jsonMapper;

  /**
   * Parsing {@link JwtClaimsDto} from string JWT token
   *
   * @param token string JWT token
   * @return dto of JWT claims
   */
  public JwtClaimsDto parseClaims(String token) {
    try {
      var signedJWT = SignedJWT.parse(token);
      return jsonMapper.readValue(signedJWT.getPayload().toString(), JwtClaimsDto.class);
    } catch (ParseException | JacksonException e) {
      log.trace("Failed to parse JWT token", e);
      throw new JwtParsingException(e.getMessage());
    }
  }

  /**
   * Converts {@link JwtClaimsDto} object to its JSON string representation.
   *
   * @param jwtClaimsDto the JWT claims DTO to serialize
   * @return JSON string representation of the claims
   * @throws JwtParsingException if serialization fails
   */
  public String serializeClaims(JwtClaimsDto jwtClaimsDto) {
    try {
      return jsonMapper.writeValueAsString(jwtClaimsDto);
    } catch (JacksonException e) {
      log.trace("Failed to serialize JwtClaimsDto", e);
      throw new JwtParsingException(e.getMessage());
    }
  }

  /**
   * Deserializes a JSON string to {@link JwtClaimsDto} object.
   *
   * @param json JSON string representation of JWT claims
   * @return deserialized JWT claims DTO or empty DTO if input is null or blank
   * @throws JwtParsingException if deserialization fails
   */
  public JwtClaimsDto deserializeClaims(String json) {
    if (json == null || json.isBlank()) {
      return new JwtClaimsDto();
    }
    try {
      return jsonMapper.readValue(json, JwtClaimsDto.class);
    } catch (JacksonException e) {
      log.warn("Failed to deserialize claims from JSON: {}", e.getMessage());
      throw new JwtParsingException(e.getMessage());
    }
  }

}
