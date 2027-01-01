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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import net.sf.json.JSONArray;
import net.sf.json.JSONException;
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

final class ChatStore {

    private static final Logger LOGGER = LogManager.getLogger(ChatStore.class);
    private final Path directory;

    ChatStore(Path directory) {
        this.directory = directory;
    }

    List<ChatSession> list() throws IOException {
        if (!Files.isDirectory(directory)) {
            return List.of();
        }
        List<ChatSession> sessions = new ArrayList<>();
        try (var files = Files.list(directory)) {
            for (Path file :
                    files.filter(path -> path.getFileName().toString().endsWith(".json"))
                            .toList()) {
                try {
                    sessions.add(read(file));
                } catch (IOException | JSONException | IllegalArgumentException e) {
                    LOGGER.warn("Could not read saved AI chat {}", file.getFileName(), e);
                }
            }
        }
        sessions.sort(
                java.util.Comparator.comparing(ChatSession::name, String.CASE_INSENSITIVE_ORDER));
        return List.copyOf(sessions);
    }

    ChatSession save(
            String id,
            String name,
            List<AiApiClient.ChatMessage> messages,
            String transcript,
            String lastUserPrompt)
            throws IOException {
        if (name == null || name.isBlank()) {
            throw new IOException("A saved chat needs a name.");
        }
        String sessionId = isValidId(id) ? id : UUID.randomUUID().toString();
        JSONArray serializedMessages = new JSONArray();
        for (AiApiClient.ChatMessage message : messages) {
            JSONObject serializedMessage = new JSONObject();
            serializedMessage.put("role", message.role());
            serializedMessage.put("content", message.content());
            serializedMessages.add(serializedMessage);
        }
        JSONObject json = new JSONObject();
        json.put("id", sessionId);
        json.put("name", name.trim());
        json.put("messages", serializedMessages);
        json.put("transcript", transcript);
        if (lastUserPrompt != null) {
            json.put("lastUserPrompt", lastUserPrompt);
        }
        Files.createDirectories(directory);
        Path temporaryFile = Files.createTempFile(directory, ".chat-", ".tmp");
        try {
            Files.writeString(temporaryFile, json.toString(), StandardCharsets.UTF_8);
            try {
                Files.move(
                        temporaryFile,
                        pathFor(sessionId),
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temporaryFile, pathFor(sessionId), StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temporaryFile);
        }
        return new ChatSession(
                sessionId, name.trim(), List.copyOf(messages), transcript, lastUserPrompt);
    }

    ChatSession load(String id) throws IOException {
        if (!isValidId(id)) {
            throw new IOException("Invalid saved chat ID.");
        }
        Path file = pathFor(id);
        if (!Files.isRegularFile(file)) {
            throw new IOException("The saved chat no longer exists.");
        }
        try {
            return read(file);
        } catch (JSONException | IllegalArgumentException e) {
            throw new IOException("Could not read the saved AI chat.", e);
        }
    }

    void delete(String id) throws IOException {
        if (!isValidId(id)) {
            throw new IOException("Invalid saved chat ID.");
        }
        Files.deleteIfExists(pathFor(id));
    }

    private ChatSession read(Path file) throws IOException {
        JSONObject json = JSONObject.fromObject(Files.readString(file, StandardCharsets.UTF_8));
        String id = json.getString("id");
        if (!isValidId(id) || !file.getFileName().toString().equals(id + ".json")) {
            throw new IOException("Invalid saved chat ID.");
        }
        JSONArray serializedMessages = json.getJSONArray("messages");
        List<AiApiClient.ChatMessage> messages = new ArrayList<>(serializedMessages.size());
        for (int i = 0; i < serializedMessages.size(); i++) {
            JSONObject message = serializedMessages.getJSONObject(i);
            messages.add(
                    new AiApiClient.ChatMessage(
                            message.getString("role"), message.getString("content")));
        }
        return new ChatSession(
                id,
                json.getString("name"),
                List.copyOf(messages),
                json.optString("transcript", ""),
                json.has("lastUserPrompt") ? json.getString("lastUserPrompt") : null);
    }

    private Path pathFor(String id) {
        return directory.resolve(id + ".json");
    }

    private static boolean isValidId(String id) {
        if (id == null) {
            return false;
        }
        try {
            return UUID.fromString(id).toString().equals(id);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    record ChatSession(
            String id,
            String name,
            List<AiApiClient.ChatMessage> messages,
            String transcript,
            String lastUserPrompt) {}
}
