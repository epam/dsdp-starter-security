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

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.UUID;

public final class CsrfUtil {

  private static final String ALGORITHM = "HmacSHA256";

  private CsrfUtil() {
  }

  /**
   * Generates a CSRF token from a random UUID (used only in external services, not use sessionId to create a token)
   *
   * @param secret secret used for token signature generation
   * @return token in {@code base64()} format
   */
  public static String generateCsrf(String secret) {
    String random = UUID.randomUUID().toString();
    String message = String.format("%s!%s", random.length(), Base64.getEncoder()
        .encodeToString(random.getBytes(StandardCharsets.UTF_8)));
    String signature = createCsrfToken(secret, message);
    return String.format("%s.%s", Base64.getEncoder()
        .encodeToString(random.getBytes(StandardCharsets.UTF_8)), signature);
  }

  public static String createCsrfToken(String secret, String data) {
    try {
      Mac mac = Mac.getInstance(ALGORITHM);

      mac.init(new SecretKeySpec(
            secret.getBytes(StandardCharsets.UTF_8),
            ALGORITHM
      ));

      byte[] raw = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));

      return java.util.Base64.getEncoder()
            .encodeToString(raw);

    } catch (NoSuchAlgorithmException | InvalidKeyException e) {
      throw new IllegalStateException(e);
    }
  }
}
