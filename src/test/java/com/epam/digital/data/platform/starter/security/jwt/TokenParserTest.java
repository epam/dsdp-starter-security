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
import com.epam.digital.data.platform.starter.security.dto.enums.SubjectType;
import com.epam.digital.data.platform.starter.security.exception.JwtParsingException;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.util.Date;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mockito;
import static org.mockito.Mockito.when;
import org.mockito.junit.jupiter.MockitoExtension;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@ExtendWith(MockitoExtension.class)
class TokenParserTest {

  /** 32-byte secret required by HMAC-SHA256 signer. */
  private static final byte[] TEST_SECRET = "test-secret-key-32-bytes-long!!!".getBytes();

  private final TokenParser tokenParser = new TokenParser(JsonMapper.builder().build());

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
  void shouldGetUserAttributesFromJwtToken() throws JOSEException {
    var claimsSet = new JWTClaimsSet.Builder()
        .subject("7004ebde-68cf-4e25-bb76-b1642a3814e5")
        .audience("test-client")
        .issueTime(new Date())
        .expirationTime(new Date(System.currentTimeMillis() + 3_600_000))
        .claim("preferred_username", "testuser")
        .claim("representative", true)
        .claim("subjectType", "INDIVIDUAL")
        .build();
    var token = buildJwt(claimsSet);

    var jwtClaimsDto = tokenParser.parseClaims(token);

    assertThat(jwtClaimsDto).isNotNull();
    assertThat(jwtClaimsDto.isRepresentative()).isTrue();
    assertThat(jwtClaimsDto.getSubjectType()).isEqualTo(SubjectType.INDIVIDUAL);
  }

  @Test
  void shouldParseJwtTokenWithMultivaluedAttributes() throws JOSEException {
    // Keycloak can emit multivalued attributes as single-element JSON arrays
    var claimsSet = new JWTClaimsSet.Builder()
        .subject("e42eeb28-6236-4bf9-84ae-518ee0ac04c3")
        .audience(List.of("test-client", "test-client-2"))
        .issueTime(new Date())
        .expirationTime(new Date(System.currentTimeMillis() + 3_600_000))
        .claim("preferred_username", "user1")
        .claim("representative", List.of("true"))
        .claim("subjectType", List.of("LEGAL"))
        .build();
    var token = buildJwt(claimsSet);

    var jwtClaimsDto = tokenParser.parseClaims(token);

    assertThat(jwtClaimsDto).isNotNull();
    assertThat(jwtClaimsDto.isRepresentative()).isTrue();
    assertThat(jwtClaimsDto.getSubjectType()).isEqualTo(SubjectType.LEGAL);
  }


  @Test
  void shouldSerializeClaimsToJson() {
    var jwtClaimsDto = new JwtClaimsDto();
    jwtClaimsDto.setSubjectType("INDIVIDUAL");
    jwtClaimsDto.setAud(new String[]{"test-client"});
    jwtClaimsDto.setRepresentative(true);

    var result = tokenParser.serializeClaims(jwtClaimsDto);

    assertThat(result).isNotNull()
        .contains("\"subjectType\":\"INDIVIDUAL\"")
        .contains("\"representative\":true")
        .contains("\"aud\":\"test-client\"");
  }

  @Test
  void shouldSerializeClaimsWithMultipleAudienceToJson() {
    var jwtClaimsDto = new JwtClaimsDto();
    jwtClaimsDto.setSubjectType("INDIVIDUAL");
    jwtClaimsDto.setAud(new String[]{"test-client", "test-client-2"});
    jwtClaimsDto.setRepresentative(true);

    var result = tokenParser.serializeClaims(jwtClaimsDto);

    assertThat(result).isNotNull()
        .contains("\"subjectType\":\"INDIVIDUAL\"")
        .contains("\"representative\":true")
        .contains("\"aud\":[\"test-client\",\"test-client-2\"]");
  }

  @Test
  void shouldSerializeEmptyClaims() {
    var jwtClaimsDto = new JwtClaimsDto();

    var result = tokenParser.serializeClaims(jwtClaimsDto);

    assertThat(result).isNotNull()
        .contains("\"representative\":false");
  }

  @Test
  void shouldThrowExceptionWhenSerializationFails() {
    var jsonMapper = Mockito.mock(JsonMapper.class);
    var tokenParserWithMock = new TokenParser(jsonMapper);
    var jwtClaimsDto = new JwtClaimsDto();

    when(jsonMapper.writeValueAsString(jwtClaimsDto))
        .thenThrow(JacksonException.class);

    assertThatThrownBy(() -> tokenParserWithMock.serializeClaims(jwtClaimsDto))
        .isInstanceOf(JwtParsingException.class);
  }

  @Test
  void shouldDeserializeValidJsonToClaims() {
    var json = "{\"subjectType\":\"INDIVIDUAL\",\"representative\":true}";

    var result = tokenParser.deserializeClaims(json);

    assertThat(result).isNotNull();
    assertThat(result.getSubjectType()).isEqualTo(SubjectType.INDIVIDUAL);
    assertThat(result.isRepresentative()).isTrue();
  }

  @Test
  void shouldReturnEmptyDtoWhenJsonIsNull() {
    var result = tokenParser.deserializeClaims(null);

    assertThat(result).isNotNull();
  }

  @Test
  void shouldReturnEmptyDtoWhenJsonIsBlank() {
    var result = tokenParser.deserializeClaims("   ");

    assertThat(result).isNotNull();
  }

  @Test
  void shouldThrowExceptionWhenDeserializationFails() {
    var jsonMapper = Mockito.mock(JsonMapper.class);
    var tokenParserWithMock = new TokenParser(jsonMapper);
    var invalidJson = "{invalid json}";

    when(jsonMapper.readValue(invalidJson, JwtClaimsDto.class))
        .thenThrow(JacksonException.class);

    assertThatThrownBy(() -> tokenParserWithMock.deserializeClaims(invalidJson))
        .isInstanceOf(JwtParsingException.class);
  }
}
