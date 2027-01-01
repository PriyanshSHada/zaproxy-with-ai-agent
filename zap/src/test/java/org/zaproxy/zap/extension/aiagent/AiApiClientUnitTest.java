/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2027 The ZAP Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.zap.extension.aiagent;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIOException;

import java.net.URI;
import java.net.http.HttpRequest;
import java.util.List;
import org.junit.jupiter.api.Test;

class AiApiClientUnitTest {

    @Test
    void shouldBuildEndpointsForBothApiFormatsAndBaseUrlForms() throws Exception {
        assertThat(AiApiClient.createEndpoint("https://api.openai.com", AiApiClient.ApiType.OPENAI))
                .isEqualTo(URI.create("https://api.openai.com/v1/chat/completions"));
        assertThat(
                        AiApiClient.createEndpoint(
                                "https://api.openai.com/v1/", AiApiClient.ApiType.OPENAI))
                .isEqualTo(URI.create("https://api.openai.com/v1/chat/completions"));
        assertThat(
                        AiApiClient.createEndpoint(
                                "https://api.anthropic.com", AiApiClient.ApiType.ANTHROPIC))
                .isEqualTo(URI.create("https://api.anthropic.com/v1/messages"));
        assertThat(
                        AiApiClient.createEndpoint(
                                "https://proxy.example/custom/v1", AiApiClient.ApiType.OPENAI))
                .isEqualTo(URI.create("https://proxy.example/custom/v1/chat/completions"));
        assertThat(
                        AiApiClient.createModelsEndpoint(
                                "https://api.openai.com/v1", AiApiClient.ApiType.OPENAI))
                .isEqualTo(URI.create("https://api.openai.com/v1/models"));
        assertThat(
                        AiApiClient.createModelsEndpoint(
                                "https://api.anthropic.com", AiApiClient.ApiType.ANTHROPIC))
                .isEqualTo(URI.create("https://api.anthropic.com/v1/models?limit=1000"));
    }

    @Test
    void shouldRejectUrlsContainingCredentialsOrQueryParameters() {
        assertThatIOException()
                .isThrownBy(
                        () ->
                                AiApiClient.createEndpoint(
                                        "https://user:password@example.com/v1",
                                        AiApiClient.ApiType.OPENAI));
        assertThatIOException()
                .isThrownBy(
                        () ->
                                AiApiClient.createEndpoint(
                                        "https://example.com/v1?token=secret",
                                        AiApiClient.ApiType.OPENAI));
    }

    @Test
    void shouldExtractOpenAiTextResponse() throws Exception {
        String response =
                """
                {"choices":[{"message":{"content":"Use parameterized queries."}}]}
                """;

        assertThat(AiApiClient.extractResponse(response, AiApiClient.ApiType.OPENAI))
                .isEqualTo("Use parameterized queries.");
    }

    @Test
    void shouldJoinAnthropicTextBlocks() throws Exception {
        String response =
                """
                {"content":[{"type":"text","text":"First point."},{"type":"tool_use","id":"x"},{"type":"text","text":"Second point."}]}
                """;

        assertThat(AiApiClient.extractResponse(response, AiApiClient.ApiType.ANTHROPIC))
                .isEqualTo("First point.\nSecond point.");
    }

    @Test
    void shouldUseProviderSpecificAuthenticationHeaders() {
        HttpRequest openAiRequest =
                AiApiClient.createRequest(
                        URI.create("https://api.example/v1/chat/completions"),
                        "secret",
                        AiApiClient.ApiType.OPENAI,
                        "example-model",
                        List.of(new AiApiClient.ChatMessage("user", "Explain this alert.")));
        HttpRequest anthropicRequest =
                AiApiClient.createRequest(
                        URI.create("https://api.example/v1/messages"),
                        "secret",
                        AiApiClient.ApiType.ANTHROPIC,
                        "example-model",
                        List.of(
                                new AiApiClient.ChatMessage("user", "Explain this alert."),
                                new AiApiClient.ChatMessage("assistant", "Prior answer.")));

        assertThat(openAiRequest.headers().firstValue("Authorization")).contains("Bearer secret");
        assertThat(anthropicRequest.headers().firstValue("x-api-key")).contains("secret");
        assertThat(anthropicRequest.headers().firstValue("anthropic-version"))
                .contains("2023-06-01");
        assertThat(anthropicRequest.headers().firstValue("Authorization")).isEmpty();
    }

    @Test
    void shouldExtractModelIdsAndRejectAnEmptyModelList() throws Exception {
        assertThat(
                        AiApiClient.extractModels(
                                "{\"data\":[{\"id\":\"model-a\"},{\"id\":\"model-b\"}]}"))
                .containsExactly("model-a", "model-b");

        assertThatIOException().isThrownBy(() -> AiApiClient.extractModels("{\"data\":[]}"));
    }

    @Test
    void shouldRejectMalformedAndEmptyProviderResponses() {
        assertThatIOException()
                .isThrownBy(
                        () -> AiApiClient.extractResponse("not-json", AiApiClient.ApiType.OPENAI));
        assertThatIOException()
                .isThrownBy(
                        () ->
                                AiApiClient.extractResponse(
                                        "{\"content\":[]}", AiApiClient.ApiType.ANTHROPIC));
        for (String response :
                List.of(
                        "{\"choices\":[]}",
                        "{\"choices\":[{\"message\":{\"content\":null}}]}",
                        "{\"choices\":[{\"message\":{\"content\":\"  \"}}]}")) {
            assertThatIOException()
                    .isThrownBy(
                            () ->
                                    AiApiClient.extractResponse(
                                            response, AiApiClient.ApiType.OPENAI));
        }
    }
}
