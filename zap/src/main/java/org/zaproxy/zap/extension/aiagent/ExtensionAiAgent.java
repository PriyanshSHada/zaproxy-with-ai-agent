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
import java.net.URI;
import java.util.List;
import net.sf.json.JSONObject;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.extension.api.API;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.view.ZapMenuItem;

public class ExtensionAiAgent extends ExtensionAdaptor {

    public static final String NAME = "ExtensionAiAgent";

    private AiAgentParam param;
    private OptionsAiAgentPanel optionsPanel;
    private AiAgentPanel assistantPanel;

    public ExtensionAiAgent() {
        super(NAME);
    }

    @Override
    public String getUIName() {
        return Constant.messages.getString("aiagent.name");
    }

    @Override
    public String getDescription() {
        return Constant.messages.getString("aiagent.description");
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);
        extensionHook.addOptionsParamSet(getParam());

        if (getView() != null) {
            extensionHook.getHookView().addOptionPanel(getOptionsPanel());
            extensionHook.getHookView().addStatusPanel(getAssistantPanel());
            ZapMenuItem openAssistant = new ZapMenuItem("aiagent.open");
            openAssistant.addActionListener(
                    e ->
                            View.getSingleton()
                                    .getMainFrame()
                                    .getWorkbench()
                                    .showPanel(getAssistantPanel()));
            extensionHook.getHookMenu().addToolsMenuItem(openAssistant);
            extensionHook.getHookMenu().addPopupMenuItem(new PopupMenuExplainWithAi(this));
        }
    }

    AiAgentParam getParam() {
        if (param == null) {
            param = new AiAgentParam();
        }
        return param;
    }

    private OptionsAiAgentPanel getOptionsPanel() {
        if (optionsPanel == null) {
            optionsPanel = new OptionsAiAgentPanel();
        }
        return optionsPanel;
    }

    private AiAgentPanel getAssistantPanel() {
        if (assistantPanel == null) {
            assistantPanel = new AiAgentPanel(this);
        }
        return assistantPanel;
    }

    void openAssistant(List<Alert> alerts) {
        getAssistantPanel().setSelectedAlerts(alerts);
        View.getSingleton().getMainFrame().getWorkbench().showPanel(getAssistantPanel());
    }

    String getAiResponse(
            List<AiApiClient.ChatMessage> conversation,
            String apiUrl,
            AiApiClient.ApiType apiType,
            String model,
            String apiKey)
            throws IOException, InterruptedException {
        return AiApiClient.complete(apiUrl, apiKey, apiType, model, conversation);
    }

    List<String> listModels(String apiUrl, AiApiClient.ApiType apiType, String apiKey)
            throws IOException, InterruptedException {
        return AiApiClient.listModels(apiUrl, apiKey, apiType);
    }

    void setModel(String model) {
        getParam().setModel(model);
    }

    List<AiAgentParam.ProviderProfile> getProfiles() {
        return getParam().getProfiles();
    }

    String getActiveProfile() {
        return getParam().getActiveProfile();
    }

    void selectProfile(String name) {
        getParam().selectProfile(name);
    }

    void saveProfile(String name, AiApiClient.ApiType apiType, String apiUrl, String model) {
        getParam().saveProfile(name, apiType, apiUrl, model);
    }

    boolean deleteProfile(String name) {
        return getParam().deleteProfile(name);
    }

    String getConfiguredModel() {
        return getParam().getModel();
    }

    String getConfiguredApiUrl() {
        return getParam().getApiUrl();
    }

    AiApiClient.ApiType getConfiguredApiType() {
        return getParam().getApiType();
    }

    ApiResponse startScan(String scanType, String targetUrl) throws IOException, ApiException {
        final URI target;
        try {
            target = URI.create(targetUrl.trim());
        } catch (IllegalArgumentException e) {
            throw new IOException("Enter a valid HTTP or HTTPS target URL.", e);
        }
        if (target.getHost() == null
                || (!"http".equalsIgnoreCase(target.getScheme())
                        && !"https".equalsIgnoreCase(target.getScheme()))
                || target.getUserInfo() != null) {
            throw new IOException(
                    "The scan target must be an HTTP(S) URL without embedded credentials.");
        }

        String prefix =
                switch (scanType) {
                    case "spider" -> "spider";
                    case "active" -> "ascan";
                    case "ajax" -> "ajaxSpider";
                    default -> throw new IOException("Unsupported scan type.");
                };
        ApiImplementor implementor = API.getInstance().getImplementors().get(prefix);
        if (implementor == null
                || implementor.getApiActions().stream()
                        .noneMatch(action -> "scan".equals(action.getName()))) {
            throw new IOException(
                    "The "
                            + scanType
                            + " scan add-on is not installed or does not provide a scan action.");
        }

        JSONObject params = new JSONObject();
        params.put("url", target.toString());
        if ("spider".equals(scanType)) {
            params.put("recurse", "true");
        }
        return implementor.handleApiAction("scan", params);
    }

    @Override
    public boolean isCore() {
        return true;
    }

    @Override
    public boolean supportsDb(String type) {
        return true;
    }
}
