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

import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.ValueSerializer;

public class StringOrArraySerializer extends ValueSerializer<Object> {
  @Override
  public void serialize(Object o, JsonGenerator jsonGenerator, SerializationContext serializationContext) {
    String[] array = (String[]) o;
    if (array == null) {
      jsonGenerator.writeNull();
    } else if (array.length == 1) {
      jsonGenerator.writeString(array[0]);
    } else {
      jsonGenerator.writeStartArray();
      for (String s : array) {
        jsonGenerator.writeString(s);
      }
      jsonGenerator.writeEndArray();
    }
  }
}
