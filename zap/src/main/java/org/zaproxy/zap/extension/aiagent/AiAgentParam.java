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

import java.util.ArrayList;
import java.util.List;
import net.sf.json.JSONArray;
import net.sf.json.JSONException;
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.common.AbstractParam;

/** Stores the non-secret settings for the AI assistant. */
public class AiAgentParam extends AbstractParam {

    private static final Logger LOGGER = LogManager.getLogger(AiAgentParam.class);
    private static final String PARAM_BASE_KEY = "aiAgent";
    private static final String PARAM_API_URL = PARAM_BASE_KEY + ".apiUrl";
    private static final String PARAM_MODEL = PARAM_BASE_KEY + ".model";
    private static final String PARAM_API_TYPE = PARAM_BASE_KEY + ".apiType";
    private static final String PARAM_PROFILES = PARAM_BASE_KEY + ".profiles";
    private static final String PARAM_ACTIVE_PROFILE = PARAM_BASE_KEY + ".activeProfile";

    private String apiUrl = "";
    private String model = "";
    private AiApiClient.ApiType apiType = AiApiClient.ApiType.OPENAI;
    private String activeProfile = "Default";
    private final List<ProviderProfile> profiles = new ArrayList<>();

    @Override
    protected void parse() {
        apiUrl = getString(PARAM_API_URL, "");
        model = getString(PARAM_MODEL, "");
        String configuredType = getString(PARAM_API_TYPE, AiApiClient.ApiType.OPENAI.name());
        try {
            apiType = AiApiClient.ApiType.valueOf(configuredType);
        } catch (IllegalArgumentException e) {
            LOGGER.warn(
                    "Unknown AI API format '{}'; using OpenAI-compatible format.", configuredType);
            apiType = AiApiClient.ApiType.OPENAI;
        }
        profiles.clear();
        String savedProfiles = getString(PARAM_PROFILES, "");
        if (!savedProfiles.isBlank()) {
            try {
                JSONArray values = JSONArray.fromObject(savedProfiles);
                for (int i = 0; i < values.size(); i++) {
                    JSONObject value = values.getJSONObject(i);
                    profiles.add(
                            new ProviderProfile(
                                    value.getString("name"),
                                    AiApiClient.ApiType.valueOf(value.getString("apiType")),
                                    value.getString("apiUrl"),
                                    value.getString("model")));
                }
            } catch (JSONException | IllegalArgumentException e) {
                LOGGER.warn(
                        "Could not read saved AI provider profiles; using the default profile.", e);
                profiles.clear();
            }
        }
        if (profiles.isEmpty()) {
            profiles.add(new ProviderProfile("Default", apiType, apiUrl, model));
        }
        String requestedProfile = getString(PARAM_ACTIVE_PROFILE, "Default");
        activeProfile =
                profiles.stream()
                        .map(ProviderProfile::name)
                        .filter(requestedProfile::equals)
                        .findFirst()
                        .orElse(profiles.get(0).name());
        loadProfile(activeProfile);
    }

    public String getApiUrl() {
        return apiUrl;
    }

    public void setApiUrl(String apiUrl) {
        String value = apiUrl == null ? "" : apiUrl.trim();
        if (!this.apiUrl.equals(value)) {
            this.apiUrl = value;
            getConfig().setProperty(PARAM_API_URL, value);
            updateActiveProfile();
        }
    }

    public String getModel() {
        return model;
    }

    public void setModel(String model) {
        String value = model == null ? "" : model.trim();
        if (!this.model.equals(value)) {
            this.model = value;
            getConfig().setProperty(PARAM_MODEL, value);
            updateActiveProfile();
        }
    }

    public AiApiClient.ApiType getApiType() {
        return apiType;
    }

    public void setApiType(AiApiClient.ApiType apiType) {
        if (apiType != null && this.apiType != apiType) {
            this.apiType = apiType;
            getConfig().setProperty(PARAM_API_TYPE, apiType.name());
            updateActiveProfile();
        }
    }

    public List<ProviderProfile> getProfiles() {
        return List.copyOf(profiles);
    }

    public String getActiveProfile() {
        return activeProfile;
    }

    public void selectProfile(String name) {
        if (profiles.stream().noneMatch(profile -> profile.name().equals(name))) {
            throw new IllegalArgumentException("Unknown AI provider profile: " + name);
        }
        activeProfile = name;
        loadProfile(name);
        getConfig().setProperty(PARAM_ACTIVE_PROFILE, activeProfile);
    }

    public void saveProfile(String name, AiApiClient.ApiType type, String url, String model) {
        String profileName = name == null ? "" : name.trim();
        if (profileName.isEmpty()) {
            throw new IllegalArgumentException("A provider profile needs a name.");
        }
        ProviderProfile profile =
                new ProviderProfile(
                        profileName,
                        type == null ? AiApiClient.ApiType.OPENAI : type,
                        url == null ? "" : url.trim(),
                        model == null ? "" : model.trim());
        profiles.removeIf(existing -> existing.name().equals(profileName));
        profiles.add(profile);
        activeProfile = profileName;
        loadProfile(profileName);
        persistProfiles();
        getConfig().setProperty(PARAM_ACTIVE_PROFILE, activeProfile);
        persistCurrentSettings();
    }

    public boolean deleteProfile(String name) {
        if (profiles.size() <= 1 || profiles.stream().noneMatch(p -> p.name().equals(name))) {
            return false;
        }
        profiles.removeIf(profile -> profile.name().equals(name));
        if (activeProfile.equals(name)) {
            activeProfile = profiles.get(0).name();
            loadProfile(activeProfile);
            getConfig().setProperty(PARAM_ACTIVE_PROFILE, activeProfile);
            persistCurrentSettings();
        }
        persistProfiles();
        return true;
    }

    private void loadProfile(String name) {
        profiles.stream()
                .filter(profile -> profile.name().equals(name))
                .findFirst()
                .ifPresent(
                        profile -> {
                            apiType = profile.apiType();
                            apiUrl = profile.apiUrl();
                            model = profile.model();
                        });
    }

    private void updateActiveProfile() {
        for (int i = 0; i < profiles.size(); i++) {
            if (profiles.get(i).name().equals(activeProfile)) {
                profiles.set(i, new ProviderProfile(activeProfile, apiType, apiUrl, model));
                persistProfiles();
                return;
            }
        }
    }

    private void persistCurrentSettings() {
        getConfig().setProperty(PARAM_API_URL, apiUrl);
        getConfig().setProperty(PARAM_MODEL, model);
        getConfig().setProperty(PARAM_API_TYPE, apiType.name());
    }

    private void persistProfiles() {
        JSONArray values = new JSONArray();
        for (ProviderProfile profile : profiles) {
            JSONObject value = new JSONObject();
            value.put("name", profile.name());
            value.put("apiType", profile.apiType().name());
            value.put("apiUrl", profile.apiUrl());
            value.put("model", profile.model());
            values.add(value);
        }
        getConfig().setProperty(PARAM_PROFILES, values.toString());
    }

    public record ProviderProfile(
            String name, AiApiClient.ApiType apiType, String apiUrl, String model) {}
}
