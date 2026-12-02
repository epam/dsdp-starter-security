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

package com.epam.digital.data.platform.starter.security.dto;

import com.epam.digital.data.platform.starter.security.dto.enums.SubjectType;
import com.epam.digital.data.platform.starter.security.json.StringOrArrayDeserializer;
import com.epam.digital.data.platform.starter.security.json.StringOrArraySerializer;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonSetter;
import java.util.List;
import java.util.Map;

import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import lombok.ToString;
import org.keycloak.representations.IDToken;
import tools.jackson.databind.annotation.JsonDeserialize;
import tools.jackson.databind.annotation.JsonSerialize;

/**
 * Dto that represents JWT claim set
 */
@Getter
@Setter
@RequiredArgsConstructor
@ToString
@JsonIgnoreProperties(ignoreUnknown = true)
@JsonInclude(JsonInclude.Include.NON_NULL)
public class JwtClaimsDto extends IDToken {

  @JsonProperty("allowed-origins")
  private List<String> allowedOrigins;
  @JsonProperty("realm_access")
  private RolesDto realmAccess;
  @JsonProperty("resource_access")
  private Map<String, RolesDto> resourceAccess;
  private String scope;
  private List<String> roles;

  @JsonProperty(AUD)
  @JsonSerialize(using = StringOrArraySerializer.class)
  @JsonDeserialize(using = StringOrArrayDeserializer.class)
  protected String[] aud;

  private SubjectType subjectType;
  private boolean representative;

  @JsonSetter("subjectType")
  public void setSubjectType(Object subjectType) {
    this.subjectType = SubjectType.valueOf(objectToString(subjectType));
  }

  @JsonSetter("representative")
  public void setRepresentative(Object representative) {
    if (representative instanceof List) {
      this.representative = Boolean.parseBoolean(((List<String>) representative).get(0));
    } else if (representative instanceof Boolean representativeBoolean) {
      this.representative = representativeBoolean;
    } else {
      this.representative = false;
    }
  }

  public void setAud(String[] aud) {
    this.aud = aud;
    this.audience = aud;
  }

  private String objectToString(Object attribute) {
    if (attribute instanceof List) {
      return ((List<String>) attribute).get(0);
    } else if (attribute instanceof String stringAttribute) {
      return stringAttribute;
    }
    return "";
  }
}
