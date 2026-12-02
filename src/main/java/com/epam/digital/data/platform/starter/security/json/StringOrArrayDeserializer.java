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

package com.epam.digital.data.platform.starter.security.json;


import tools.jackson.core.JsonParser;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;

import java.util.ArrayList;

public class StringOrArrayDeserializer extends ValueDeserializer<Object> {

  @Override
  public Object deserialize(JsonParser jsonParser, DeserializationContext deserializationContext) {
    JsonNode jsonNode = jsonParser.readValueAsTree();
    if (jsonNode.isArray()) {
      ArrayList<String> a = new ArrayList<>(1);
      for (JsonNode node : jsonNode) {
        a.add(node.stringValue());
      }
      return a.toArray(new String[0]);
    } else {
      return new String[]{jsonNode.stringValue()};
    }
  }
}
