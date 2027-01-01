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

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ChatStoreUnitTest {

    @TempDir Path tempDir;

    @Test
    void shouldSaveLoadAndDeleteChatsWithoutPersistingApiKeys() throws Exception {
        ChatStore store = new ChatStore(tempDir.resolve("chats"));
        List<AiApiClient.ChatMessage> messages =
                List.of(
                        new AiApiClient.ChatMessage(
                                "user", "Explain the finding.\n\nSelected alert details"),
                        new AiApiClient.ChatMessage("assistant", "This is the explanation."));

        ChatStore.ChatSession saved =
                store.save(null, "  Review  ", messages, "transcript", "Explain the finding.");

        assertThat(saved.name()).isEqualTo("Review");
        assertThat(store.list()).containsExactly(saved);
        assertThat(store.load(saved.id())).isEqualTo(saved);
        assertThat(store.load(saved.id()).lastUserPrompt()).isEqualTo("Explain the finding.");
        assertThat(Files.readString(tempDir.resolve("chats").resolve(saved.id() + ".json")))
                .doesNotContain("apiKey")
                .doesNotContain("secret");

        store.delete(saved.id());

        assertThat(store.list()).isEmpty();
    }

    @Test
    void shouldRejectInvalidChatIds() {
        ChatStore store = new ChatStore(tempDir.resolve("chats"));

        assertThatIOException().isThrownBy(() -> store.load("../outside"));
        assertThatIOException().isThrownBy(() -> store.delete("../outside"));
    }

    @Test
    void shouldReplaceSavedChatsWithoutLeavingTemporaryFiles() throws Exception {
        Path directory = tempDir.resolve("chats");
        ChatStore store = new ChatStore(directory);
        ChatStore.ChatSession first = store.save(null, "Original", List.of(), "old", null);

        ChatStore.ChatSession updated = store.save(first.id(), "Updated", List.of(), "new", null);

        assertThat(store.load(first.id())).isEqualTo(updated);
        try (var files = Files.list(directory)) {
            assertThat(files.map(path -> path.getFileName().toString()).toList())
                    .containsExactly(first.id() + ".json");
        }
    }

    @Test
    void shouldKeepValidChatsAccessibleWhenAnotherFileIsDamaged() throws Exception {
        Path directory = tempDir.resolve("chats");
        ChatStore store = new ChatStore(directory);
        ChatStore.ChatSession saved = store.save(null, "Valid", List.of(), "transcript", null);
        Files.writeString(directory.resolve("broken.json"), "not json");
        Files.copy(directory.resolve(saved.id() + ".json"), directory.resolve("different.json"));

        assertThat(store.list()).containsExactly(saved);
        assertThat(store.load(saved.id())).isEqualTo(saved);
    }

    @Test
    void shouldLoadOlderChatsWithoutReusingEmbeddedAlertContext() throws Exception {
        ChatStore store = new ChatStore(tempDir);
        ChatStore.ChatSession saved =
                store.save(
                        null,
                        "Older chat",
                        List.of(new AiApiClient.ChatMessage("user", "Question and alert data")),
                        "transcript",
                        null);

        assertThat(store.load(saved.id()).messages()).containsExactlyElementsOf(saved.messages());
        assertThat(store.load(saved.id()).lastUserPrompt()).isNull();
    }
}
