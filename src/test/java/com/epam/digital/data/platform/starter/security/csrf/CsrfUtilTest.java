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

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

class CsrfUtilTest {

  private static final String SECRET = "secret";
  private static final String ALGORITHM = "HmacSHA256";

  @Test
  void shouldGenerateBase64EncodedTokenWithValidSignature() {
	String encodedToken = CsrfUtil.generateCsrf( SECRET);

	String[] parts = encodedToken.split("\\.");

	assertThat(parts).hasSize(2);
	assertThat(parts[0]).isNotBlank();
	var random = new String(Base64.getDecoder().decode(parts[0]));
	var signature = parts[1];
	String message = String.format("%s!%s", random.length(), Base64.getEncoder().encodeToString(random.getBytes()));
	assertThat(signature).isEqualTo(createCsrfToken(SECRET, message));
  }

  @Test
  void shouldGenerateDifferentTokensOnSubsequentCalls() {
	String firstToken = CsrfUtil.generateCsrf(SECRET);
	String secondToken = CsrfUtil.generateCsrf(SECRET);

	assertThat(firstToken).isNotBlank();
	assertThat(secondToken).isNotBlank();
	assertThat(firstToken).isNotEqualTo(secondToken);
  }

  private String createCsrfToken(String secret, String data) {
	try {
	  Mac mac = Mac.getInstance(ALGORITHM);
	  mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), ALGORITHM));
	  return Base64.getEncoder().encodeToString(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
	} catch (Exception e) {
	  throw new RuntimeException(e);
	}
  }
}

