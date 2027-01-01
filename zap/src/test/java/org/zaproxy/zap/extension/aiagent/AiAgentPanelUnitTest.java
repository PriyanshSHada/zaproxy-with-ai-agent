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

import java.util.List;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;

class AiAgentPanelUnitTest {

    @Test
    void shouldIncludeFindingDetailsButNotTheAlertUrl() {
        Alert alert =
                Alert.builder()
                        .setName("SQL Injection")
                        .setRisk(Alert.RISK_HIGH)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription("Untrusted input reached a database query.")
                        .setEvidence("database error")
                        .setUri("https://example.test/item?token=secret")
                        .build();

        String context = AiAgentPanel.createAlertContext(alert);

        assertThat(context)
                .contains("Name: SQL Injection")
                .contains("Risk: High")
                .contains("Evidence: database error")
                .doesNotContain("example.test")
                .doesNotContain("token=secret");
    }

    @Test
    void shouldIncludeOnlySanitizedHttpMetadataWhenExplicitlyRequested() throws Exception {
        HttpMessage message =
                new HttpMessage(
                        "POST /submit?token=query-secret HTTP/1.1\r\n"
                                + "Host: example.test\r\n"
                                + "Authorization: Bearer header-secret\r\n"
                                + "Cookie: session=cookie-secret\r\n"
                                + "X-Session: custom-session-secret\r\n"
                                + "X-Internal-User: private-user\r\n"
                                + "Accept: application/json\r\n\r\n",
                        "password=body-secret".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                        "HTTP/1.1 200 OK\r\n"
                                + "Content-Type: application/json\r\n"
                                + "Set-Cookie: id=response-secret\r\n\r\n",
                        "response-body-secret".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Alert alert = Alert.builder().setName("Finding").setMessage(message).build();

        String context = AiAgentPanel.createAlertsContext(List.of(alert), true);

        assertThat(context)
                .contains("Target URL (query omitted): http://example.test/submit")
                .contains("Request method: POST")
                .contains("Request header Accept: application/json")
                .contains("Response status: 200")
                .contains("Response header Content-Type: application/json")
                .doesNotContain("query-secret")
                .doesNotContain("header-secret")
                .doesNotContain("cookie-secret")
                .doesNotContain("custom-session-secret")
                .doesNotContain("private-user")
                .doesNotContain("body-secret")
                .doesNotContain("response-secret");
    }

    @Test
    void shouldBoundLongAlertDetails() {
        Alert alert = Alert.builder().setName("Finding").setDescription("x".repeat(30000)).build();

        String context = AiAgentPanel.createAlertContext(alert);

        assertThat(context).contains("[Alert details truncated.]").hasSizeLessThan(2400);
    }

    @Test
    void shouldSummarizeMultipleAlertsInRiskOrder() {
        Alert low = Alert.builder().setName("Low finding").setRisk(Alert.RISK_LOW).build();
        Alert high = Alert.builder().setName("High finding").setRisk(Alert.RISK_HIGH).build();

        String context = AiAgentPanel.createAlertsContext(List.of(low, high), false);

        assertThat(context.indexOf("Name: High finding"))
                .isLessThan(context.indexOf("Name: Low finding"));
    }

    @Test
    void shouldOmitEvidenceParameterAndAttackWhenMinimizingAlertData() {
        Alert alert =
                Alert.builder()
                        .setName("Finding")
                        .setDescription("Finding description")
                        .setEvidence("sensitive evidence")
                        .setParam("sensitive parameter")
                        .setAttack("sensitive attack")
                        .build();

        String context = AiAgentPanel.createAlertsContext(List.of(alert), false, true);

        assertThat(context)
                .contains("Name: Finding")
                .contains("Description: Finding description")
                .doesNotContain("sensitive evidence")
                .doesNotContain("sensitive parameter")
                .doesNotContain("sensitive attack");
    }

    @Test
    void shouldLimitRequestHistoryWithoutChangingTheSavedConversation() {
        java.util.ArrayList<AiApiClient.ChatMessage> history = new java.util.ArrayList<>();
        for (int i = 0; i < 12; i++) {
            history.add(new AiApiClient.ChatMessage("user", "question " + i));
            history.add(new AiApiClient.ChatMessage("assistant", "answer " + i));
        }
        history.add(new AiApiClient.ChatMessage("user", "latest question"));

        List<AiApiClient.ChatMessage> request = AiAgentPanel.boundedHistory(history);

        assertThat(history).hasSize(25);
        assertThat(request).hasSize(19);
        assertThat(request.get(0).role()).isEqualTo("user");
        assertThat(request.get(request.size() - 1).content()).isEqualTo("latest question");
    }
}
