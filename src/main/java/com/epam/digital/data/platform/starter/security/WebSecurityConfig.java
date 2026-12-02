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

package com.epam.digital.data.platform.starter.security;

import com.epam.digital.data.platform.starter.security.config.Whitelist;
import com.epam.digital.data.platform.starter.security.csrf.HmacCsrfTokenRepository;
import com.epam.digital.data.platform.starter.security.jwt.DdmSecurityConfigurerAdapter;
import com.epam.digital.data.platform.starter.security.jwt.JwtAuthenticationFilter;
import com.epam.digital.data.platform.starter.security.jwt.JwtSecurityContextUtils;
import com.epam.digital.data.platform.starter.security.jwt.TokenProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;

import java.util.List;

@Order(WebSecurityConfig.DEFAULT_ORDER)
@EnableWebSecurity
@EnableMethodSecurity(securedEnabled = true)
@ConditionalOnProperty(prefix = "platform.security", name = "enabled", matchIfMissing = true)
public class WebSecurityConfig {

  public static final int DEFAULT_ORDER = Ordered.HIGHEST_PRECEDENCE + 10;

  private final AccessDeniedHandler accessDeniedHandler;
  private final AuthenticationEntryPoint authenticationErrorHandler;
  private final Whitelist whitelist;
  private final List<DdmSecurityConfigurerAdapter> adapters;
  private final JwtSecurityContextUtils jwtSecurityContextUtils;

  private final boolean csrfEnabled;

  public WebSecurityConfig(
      AccessDeniedHandler accessDeniedHandler,
      AuthenticationEntryPoint authenticationErrorHandler,
      Whitelist whitelist,
      List<DdmSecurityConfigurerAdapter> adapters,
      JwtSecurityContextUtils jwtSecurityContextUtils,
      @Value("${platform.security.csrf.enabled:false}") boolean csrfEnabled) {
    this.accessDeniedHandler = accessDeniedHandler;
    this.authenticationErrorHandler = authenticationErrorHandler;
    this.whitelist = whitelist;
    this.adapters = List.copyOf(adapters);
    this.jwtSecurityContextUtils = jwtSecurityContextUtils;
    this.csrfEnabled = csrfEnabled;
  }

  @Bean
  public WebSecurityCustomizer webSecurityCustomizer() {
    return web -> web.ignoring().requestMatchers(whitelist.getRequestMatcher());
  }

  /** FalsePositive
   * java:S4502 — There is a possibility to disable CSRF protection for development mode of service.
   * java:S3330 — CookieCsrfTokenRepository.withHttpOnlyFalse() is intentional.
   * The CSRF token cookie must be readable by JavaScript so that frontend code can
   * include the token in request headers. This is the standard Spring Security pattern
   * for SPA/AJAX-based CSRF protection.
   */
  @SuppressWarnings({"java:S4502", "java:S3330"})
  @Bean
  public SecurityFilterChain generalFilterChain(
      HttpSecurity http, TokenProvider tokenProvider, Whitelist whitelist,
      @Value("${CSRF_SECRET:#{null}}") String csrfSecret) {
    http.addFilterBefore(new JwtAuthenticationFilter(tokenProvider, whitelist), CsrfFilter.class);

    if (csrfEnabled) {
      CsrfTokenRequestAttributeHandler delegate = new CsrfTokenRequestAttributeHandler();
      delegate.setCsrfRequestAttributeName(null);
      http.csrf(crf -> crf.csrfTokenRepository(csrfSecret != null ?
              new HmacCsrfTokenRepository(csrfSecret, jwtSecurityContextUtils) :
              CookieCsrfTokenRepository.withHttpOnlyFalse())
            .csrfTokenRequestHandler(delegate));
    } else {
      http.csrf(AbstractHttpConfigurer::disable);
    }
    http.
        exceptionHandling(ex -> ex.authenticationEntryPoint(authenticationErrorHandler)
            .accessDeniedHandler(accessDeniedHandler)).
        sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)).
        authorizeHttpRequests(auth -> auth.anyRequest().authenticated());

    for (DdmSecurityConfigurerAdapter adapter : adapters) {
      http.with(adapter, Customizer.withDefaults());
    }
    return http.build();
  }

  @Bean
  public InMemoryUserDetailsManager inMemoryUserDetailsManager() {
    return new InMemoryUserDetailsManager();
  }
}
