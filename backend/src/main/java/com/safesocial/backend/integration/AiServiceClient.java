package com.safesocial.backend.integration;

import com.safesocial.backend.integration.AiServiceDtos.TextAnalyzeRequest;
import com.safesocial.backend.integration.AiServiceDtos.TextAnalyzeResponse;
import com.safesocial.backend.integration.AiServiceDtos.UrlAnalyzeRequest;
import com.safesocial.backend.integration.AiServiceDtos.UrlAnalyzeResponse;
import java.time.Duration;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

@Component
public class AiServiceClient {

    private static final Logger log = LoggerFactory.getLogger(AiServiceClient.class);
    private final RestClient restClient;

    public AiServiceClient(AiServiceProperties properties) {
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofMillis(properties.connectTimeoutMs()));
        requestFactory.setReadTimeout(Duration.ofMillis(properties.readTimeoutMs()));

        this.restClient = RestClient.builder()
                .baseUrl(properties.baseUrl())
                .requestFactory(requestFactory)
                .build();
    }

    public Optional<TextAnalyzeResponse> analyzeText(String text) {
        try {
            TextAnalyzeResponse response = restClient.post()
                    .uri("/analyze/text")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(new TextAnalyzeRequest(text))
                    .retrieve()
                    .body(TextAnalyzeResponse.class);
            return Optional.ofNullable(response);
        } catch (RestClientException ex) {
            log.warn("AI service /analyze/text unavailable: {}", ex.getMessage());
            return Optional.empty();
        }
    }

    public Optional<UrlAnalyzeResponse> analyzeUrl(String url) {
        try {
            UrlAnalyzeResponse response = restClient.post()
                    .uri("/analyze/url")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(new UrlAnalyzeRequest(url))
                    .retrieve()
                    .body(UrlAnalyzeResponse.class);
            return Optional.ofNullable(response);
        } catch (RestClientException ex) {
            log.warn("AI service /analyze/url unavailable: {}", ex.getMessage());
            return Optional.empty();
        }
    }
}
