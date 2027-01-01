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

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import javax.swing.filechooser.FileNameExtensionFilter;
import org.apache.commons.httpclient.URIException;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.extension.AbstractPanel;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.api.ApiResponse;

@SuppressWarnings("serial")
public class AiAgentPanel extends AbstractPanel {

    private static final int MAX_ALERT_CONTEXT_LENGTH = 2200;
    private static final int MAX_ALERT_FIELD_LENGTH = 500;
    private static final int MAX_COMBINED_CONTEXT_LENGTH = 24000;
    private static final int MAX_ALERTS_PER_REQUEST = 10;
    private static final int MAX_HISTORY_MESSAGES = 20;

    private static final String[] PROMPT_TEMPLATE_KEYS = {
        "aiagent.prompt.explain",
        "aiagent.prompt.prioritize",
        "aiagent.prompt.validate",
        "aiagent.prompt.remediate"
    };

    private final ExtensionAiAgent extension;
    private final JTextArea conversation = new JTextArea();
    private final JTextField prompt = new JTextField();
    private final JPasswordField apiKey = new JPasswordField(20);
    private final JComboBox<String> modelSelector = new JComboBox<>();
    private final JComboBox<String> profileSelector = new JComboBox<>();
    private final JComboBox<String> promptTemplates = new JComboBox<>();
    private final JComboBox<ChatStore.ChatSession> chatSelector = new JComboBox<>();
    private final JButton sendButton = new JButton(Constant.messages.getString("aiagent.send"));
    private final JButton testConnectionButton =
            new JButton(Constant.messages.getString("aiagent.testConnection"));
    private final JButton cancelButton = new JButton(Constant.messages.getString("aiagent.cancel"));
    private final JButton clearButton = new JButton(Constant.messages.getString("aiagent.clear"));
    private final JButton exportButton = new JButton(Constant.messages.getString("aiagent.export"));
    private final JButton clearKeyButton =
            new JButton(Constant.messages.getString("aiagent.clearKey"));
    private final JButton saveProfileButton =
            new JButton(Constant.messages.getString("aiagent.saveProfile"));
    private final JButton deleteProfileButton =
            new JButton(Constant.messages.getString("aiagent.deleteProfile"));
    private final JButton saveChatButton =
            new JButton(Constant.messages.getString("aiagent.saveChat"));
    private final JButton loadChatButton =
            new JButton(Constant.messages.getString("aiagent.loadChat"));
    private final JButton deleteChatButton =
            new JButton(Constant.messages.getString("aiagent.deleteChat"));
    private final JButton copyAnswerButton =
            new JButton(Constant.messages.getString("aiagent.copyAnswer"));
    private final JButton reusePromptButton =
            new JButton(Constant.messages.getString("aiagent.reusePrompt"));
    private final JButton removeAlertsButton =
            new JButton(Constant.messages.getString("aiagent.removeAlerts"));
    private final JLabel selectedAlertsLabel = new JLabel();
    private final JCheckBox includeContext =
            new JCheckBox(Constant.messages.getString("aiagent.includeHttpContext"));
    private final JCheckBox minimizeAlertData =
            new JCheckBox(Constant.messages.getString("aiagent.minimizeAlertData"), true);
    private final JCheckBox previewBeforeSend =
            new JCheckBox(Constant.messages.getString("aiagent.previewBeforeSend"), true);
    private final JTextField scanTarget = new JTextField(32);
    private final JLabel statusLabel = new JLabel();
    private final List<AiApiClient.ChatMessage> history = new ArrayList<>();
    private final List<JButton> scanButtons = new ArrayList<>();
    private final Map<String, String> profileKeys = new HashMap<>();
    private final ChatStore chatStore =
            new ChatStore(java.nio.file.Path.of(Constant.getZapHome(), "ai-agent", "chats"));
    private List<Alert> selectedAlerts = List.of();
    private boolean includeHttpContext;
    private SwingWorker<?, ?> activeWorker;
    private String currentChatId;
    private String lastAssistantResponse;
    private String lastUserPrompt;
    private boolean updatingProfileSelector;

    AiAgentPanel(ExtensionAiAgent extension) {
        this.extension = extension;
        setName(Constant.messages.getString("aiagent.panel.name"));
        setLayout(new BorderLayout(6, 6));

        conversation.setEditable(false);
        conversation.setLineWrap(true);
        conversation.setWrapStyleWord(true);
        add(new JScrollPane(conversation), BorderLayout.CENTER);

        JTextArea privacyNote = new JTextArea(Constant.messages.getString("aiagent.privacyNote"));
        privacyNote.setEditable(false);
        privacyNote.setLineWrap(true);
        privacyNote.setWrapStyleWord(true);
        privacyNote.setOpaque(false);
        add(privacyNote, BorderLayout.NORTH);

        modelSelector.setEditable(true);
        modelSelector.setPreferredSize(
                new java.awt.Dimension(250, modelSelector.getPreferredSize().height));
        setModel(extension.getConfiguredModel());
        loadProfiles(extension.getActiveProfile());
        for (String promptTemplateKey : PROMPT_TEMPLATE_KEYS) {
            promptTemplates.addItem(Constant.messages.getString(promptTemplateKey));
        }
        chatSelector.setRenderer(
                (list, value, index, isSelected, cellHasFocus) -> {
                    JLabel label = new JLabel(value == null ? "" : value.name());
                    if (isSelected) {
                        label.setOpaque(true);
                        label.setBackground(list.getSelectionBackground());
                        label.setForeground(list.getSelectionForeground());
                    }
                    return label;
                });

        JPanel controls = new JPanel(new BorderLayout(4, 4));
        JPanel keyPanel = new JPanel(new FlowLayout(FlowLayout.LEADING));
        keyPanel.add(new JLabel(Constant.messages.getString("aiagent.apiKey")));
        keyPanel.add(apiKey);
        keyPanel.add(testConnectionButton);
        cancelButton.setEnabled(false);
        keyPanel.add(cancelButton);
        clearKeyButton.addActionListener(e -> clearApiKey());
        keyPanel.add(clearKeyButton);
        controls.add(keyPanel, BorderLayout.NORTH);

        JPanel promptPanel = new JPanel(new BorderLayout(4, 4));
        JPanel promptChoices = new JPanel(new FlowLayout(FlowLayout.LEADING));
        promptChoices.add(new JLabel(Constant.messages.getString("aiagent.profile")));
        promptChoices.add(profileSelector);
        saveProfileButton.addActionListener(e -> saveProviderProfile());
        deleteProfileButton.addActionListener(e -> deleteProviderProfile());
        promptChoices.add(saveProfileButton);
        promptChoices.add(deleteProfileButton);
        promptChoices.add(new JLabel(Constant.messages.getString("aiagent.model")));
        promptChoices.add(modelSelector);
        promptChoices.add(promptTemplates);
        promptPanel.add(promptChoices, BorderLayout.NORTH);
        promptPanel.add(prompt, BorderLayout.CENTER);
        promptPanel.add(sendButton, BorderLayout.EAST);
        controls.add(promptPanel, BorderLayout.CENTER);

        JPanel actionPanel = new JPanel(new FlowLayout(FlowLayout.LEADING));
        includeContext.setToolTipText(
                Constant.messages.getString("aiagent.includeHttpContext.tooltip"));
        includeContext.addActionListener(e -> includeHttpContext = includeContext.isSelected());
        actionPanel.add(includeContext);
        minimizeAlertData.setToolTipText(
                Constant.messages.getString("aiagent.minimizeAlertData.tooltip"));
        actionPanel.add(minimizeAlertData);
        actionPanel.add(previewBeforeSend);
        selectedAlertsLabel.setToolTipText(
                Constant.messages.getString("aiagent.pendingAlerts.tooltip"));
        actionPanel.add(selectedAlertsLabel);
        removeAlertsButton.addActionListener(e -> updateSelectedAlerts(List.of()));
        actionPanel.add(removeAlertsButton);
        updateSelectedAlerts(List.of());

        clearButton.addActionListener(e -> clearConversation());
        actionPanel.add(clearButton);

        exportButton.addActionListener(e -> exportConversation());
        actionPanel.add(exportButton);
        saveChatButton.addActionListener(e -> saveChat());
        actionPanel.add(saveChatButton);
        actionPanel.add(chatSelector);
        loadChatButton.addActionListener(e -> loadSelectedChat());
        actionPanel.add(loadChatButton);
        deleteChatButton.addActionListener(e -> deleteSelectedChat());
        actionPanel.add(deleteChatButton);
        copyAnswerButton.addActionListener(e -> copyLastAnswer());
        actionPanel.add(copyAnswerButton);
        reusePromptButton.addActionListener(e -> reuseLastPrompt());
        actionPanel.add(reusePromptButton);
        actionPanel.add(statusLabel);

        JPanel scanPanel = new JPanel(new FlowLayout(FlowLayout.LEADING));
        scanPanel.add(new JLabel(Constant.messages.getString("aiagent.scanTarget")));
        scanPanel.add(scanTarget);
        JButton reviewButton = new JButton(Constant.messages.getString("aiagent.passiveReview"));
        reviewButton.addActionListener(e -> startPassiveReview());
        scanButtons.add(reviewButton);
        scanPanel.add(reviewButton);
        addScanButton(scanPanel, "spider", "aiagent.startSpider");
        addScanButton(scanPanel, "active", "aiagent.startActiveScan");
        addScanButton(scanPanel, "ajax", "aiagent.startAjaxSpider");

        JPanel bottomControls = new JPanel(new BorderLayout());
        bottomControls.add(actionPanel, BorderLayout.NORTH);
        bottomControls.add(scanPanel, BorderLayout.SOUTH);
        controls.add(bottomControls, BorderLayout.SOUTH);
        add(controls, BorderLayout.SOUTH);

        sendButton.addActionListener(e -> sendPrompt());
        prompt.addActionListener(e -> sendPrompt());
        testConnectionButton.addActionListener(e -> testConnectionAndLoadModels());
        cancelButton.addActionListener(e -> cancelRequest());
        profileSelector.addActionListener(e -> profileSelected());
        promptTemplates.addActionListener(e -> applyPromptTemplate());
        refreshSavedChats();
        setShowByDefault(false);
    }

    private void loadProfiles(String activeProfile) {
        updatingProfileSelector = true;
        try {
            profileSelector.removeAllItems();
            for (AiAgentParam.ProviderProfile profile : extension.getProfiles()) {
                profileSelector.addItem(profile.name());
            }
            profileSelector.setSelectedItem(activeProfile);
        } finally {
            updatingProfileSelector = false;
        }
    }

    private void profileSelected() {
        if (updatingProfileSelector) {
            return;
        }
        Object selected = profileSelector.getSelectedItem();
        if (!(selected instanceof String profileName)) {
            return;
        }
        profileKeys.put(extension.getActiveProfile(), new String(apiKey.getPassword()));
        extension.selectProfile(profileName);
        apiKey.setText(profileKeys.getOrDefault(profileName, ""));
        modelSelector.removeAllItems();
        setModel(extension.getConfiguredModel());
    }

    private void saveProviderProfile() {
        AiAgentParam.ProviderProfile active =
                extension.getProfiles().stream()
                        .filter(p -> p.name().equals(extension.getActiveProfile()))
                        .findFirst()
                        .orElseThrow();
        JTextField name = new JTextField(active.name(), 24);
        JComboBox<AiApiClient.ApiType> type = new JComboBox<>(AiApiClient.ApiType.values());
        type.setSelectedItem(active.apiType());
        JTextField apiUrl = new JTextField(active.apiUrl(), 32);
        String configuredModel = selectedModel();
        JTextField model =
                new JTextField(configuredModel.isBlank() ? active.model() : configuredModel, 24);
        JPanel fields = new JPanel(new java.awt.GridLayout(0, 2, 4, 4));
        fields.add(new JLabel(Constant.messages.getString("aiagent.profileName")));
        fields.add(name);
        fields.add(new JLabel(Constant.messages.getString("aiagent.options.apiType")));
        fields.add(type);
        fields.add(new JLabel(Constant.messages.getString("aiagent.options.apiUrl")));
        fields.add(apiUrl);
        fields.add(new JLabel(Constant.messages.getString("aiagent.options.model")));
        fields.add(model);
        if (JOptionPane.showConfirmDialog(
                        this,
                        fields,
                        Constant.messages.getString("aiagent.saveProfile"),
                        JOptionPane.OK_CANCEL_OPTION,
                        JOptionPane.PLAIN_MESSAGE)
                != JOptionPane.OK_OPTION) {
            return;
        }
        String profileName = name.getText().trim();
        if (profileName.isEmpty()) {
            showError(Constant.messages.getString("aiagent.profileNameRequired"));
            return;
        }
        if (extension.getProfiles().stream().anyMatch(p -> p.name().equals(profileName))
                && JOptionPane.showConfirmDialog(
                                this,
                                Constant.messages.getString("aiagent.confirmReplaceProfile"),
                                Constant.messages.getString("aiagent.saveProfile"),
                                JOptionPane.YES_NO_OPTION)
                        != JOptionPane.YES_OPTION) {
            return;
        }
        profileKeys.put(extension.getActiveProfile(), new String(apiKey.getPassword()));
        extension.saveProfile(
                profileName,
                (AiApiClient.ApiType) type.getSelectedItem(),
                apiUrl.getText(),
                model.getText());
        loadProfiles(profileName);
        apiKey.setText(profileKeys.getOrDefault(profileName, ""));
        modelSelector.removeAllItems();
        setModel(model.getText());
    }

    private void deleteProviderProfile() {
        String profileName = (String) profileSelector.getSelectedItem();
        if (profileName == null || extension.getProfiles().size() <= 1) {
            showError(Constant.messages.getString("aiagent.lastProfile"));
            return;
        }
        if (JOptionPane.showConfirmDialog(
                        this,
                        Constant.messages.getString("aiagent.confirmDeleteProfile", profileName),
                        Constant.messages.getString("aiagent.deleteProfile"),
                        JOptionPane.YES_NO_OPTION)
                != JOptionPane.YES_OPTION) {
            return;
        }
        profileKeys.remove(profileName);
        extension.deleteProfile(profileName);
        loadProfiles(extension.getActiveProfile());
        apiKey.setText(profileKeys.getOrDefault(extension.getActiveProfile(), ""));
        modelSelector.removeAllItems();
        setModel(extension.getConfiguredModel());
    }

    private void clearApiKey() {
        profileKeys.remove(extension.getActiveProfile());
        apiKey.setText("");
        apiKey.requestFocusInWindow();
        statusLabel.setText(Constant.messages.getString("aiagent.keyCleared"));
    }

    private void refreshSavedChats() {
        try {
            List<ChatStore.ChatSession> sessions = chatStore.list();
            chatSelector.removeAllItems();
            for (ChatStore.ChatSession session : sessions) {
                chatSelector.addItem(session);
            }
        } catch (IOException e) {
            showError(e.getMessage());
        }
    }

    private void saveChat() {
        if (history.isEmpty()) {
            showError(Constant.messages.getString("aiagent.noChatToSave"));
            return;
        }
        if (JOptionPane.showConfirmDialog(
                        this,
                        Constant.messages.getString("aiagent.confirmSaveChat"),
                        Constant.messages.getString("aiagent.saveChat"),
                        JOptionPane.YES_NO_OPTION)
                != JOptionPane.YES_OPTION) {
            return;
        }
        String proposedName =
                currentChatId == null
                        ? Constant.messages.getString("aiagent.newChatName")
                        : chatName(currentChatId);
        String name =
                JOptionPane.showInputDialog(
                        this, Constant.messages.getString("aiagent.chatName"), proposedName);
        if (name == null || name.isBlank()) {
            return;
        }
        try {
            ChatStore.ChatSession saved =
                    chatStore.save(
                            currentChatId, name, history, conversation.getText(), lastUserPrompt);
            currentChatId = saved.id();
            refreshSavedChats();
            selectChat(saved.id());
            statusLabel.setText(Constant.messages.getString("aiagent.chatSaved", saved.name()));
        } catch (IOException e) {
            showError(e.getMessage());
        }
    }

    private String chatName(String id) {
        for (int i = 0; i < chatSelector.getItemCount(); i++) {
            ChatStore.ChatSession session = chatSelector.getItemAt(i);
            if (session.id().equals(id)) {
                return session.name();
            }
        }
        return Constant.messages.getString("aiagent.newChatName");
    }

    private void loadSelectedChat() {
        ChatStore.ChatSession selected = (ChatStore.ChatSession) chatSelector.getSelectedItem();
        if (selected == null) {
            return;
        }
        if (!history.isEmpty()
                && JOptionPane.showConfirmDialog(
                                this,
                                Constant.messages.getString("aiagent.confirmLoadChat"),
                                Constant.messages.getString("aiagent.loadChat"),
                                JOptionPane.YES_NO_OPTION)
                        != JOptionPane.YES_OPTION) {
            return;
        }
        try {
            ChatStore.ChatSession loaded = chatStore.load(selected.id());
            history.clear();
            history.addAll(loaded.messages());
            conversation.setText(loaded.transcript());
            currentChatId = loaded.id();
            updateSelectedAlerts(List.of());
            lastUserPrompt = loaded.lastUserPrompt();
            lastAssistantResponse =
                    loaded.messages().stream()
                            .filter(message -> "assistant".equals(message.role()))
                            .reduce((first, second) -> second)
                            .map(AiApiClient.ChatMessage::content)
                            .orElse(null);
            statusLabel.setText(Constant.messages.getString("aiagent.chatLoaded", loaded.name()));
        } catch (IOException e) {
            showError(e.getMessage());
            refreshSavedChats();
        }
    }

    private void deleteSelectedChat() {
        ChatStore.ChatSession selected = (ChatStore.ChatSession) chatSelector.getSelectedItem();
        if (selected == null
                || JOptionPane.showConfirmDialog(
                                this,
                                Constant.messages.getString(
                                        "aiagent.confirmDeleteChat", selected.name()),
                                Constant.messages.getString("aiagent.deleteChat"),
                                JOptionPane.YES_NO_OPTION)
                        != JOptionPane.YES_OPTION) {
            return;
        }
        try {
            chatStore.delete(selected.id());
            if (selected.id().equals(currentChatId)) {
                currentChatId = null;
            }
            refreshSavedChats();
            statusLabel.setText(Constant.messages.getString("aiagent.chatDeleted"));
        } catch (IOException e) {
            showError(e.getMessage());
        }
    }

    private void selectChat(String id) {
        for (int i = 0; i < chatSelector.getItemCount(); i++) {
            if (chatSelector.getItemAt(i).id().equals(id)) {
                chatSelector.setSelectedIndex(i);
                return;
            }
        }
    }

    private void copyLastAnswer() {
        if (lastAssistantResponse == null || lastAssistantResponse.isBlank()) {
            showError(Constant.messages.getString("aiagent.noAnswerToCopy"));
            return;
        }
        try {
            Toolkit.getDefaultToolkit()
                    .getSystemClipboard()
                    .setContents(new StringSelection(lastAssistantResponse), null);
            statusLabel.setText(Constant.messages.getString("aiagent.answerCopied"));
        } catch (java.awt.HeadlessException | IllegalStateException e) {
            showError(Constant.messages.getString("aiagent.clipboardUnavailable"));
        }
    }

    private void reuseLastPrompt() {
        if (lastUserPrompt == null || lastUserPrompt.isBlank()) {
            showError(Constant.messages.getString("aiagent.noPromptToReuse"));
            return;
        }
        prompt.setText(lastUserPrompt);
        prompt.requestFocusInWindow();
    }

    private void addScanButton(JPanel panel, String scanType, String labelKey) {
        JButton button = new JButton(Constant.messages.getString(labelKey));
        button.addActionListener(e -> confirmAndStartScan(scanType));
        scanButtons.add(button);
        panel.add(button);
    }

    private void startPassiveReview() {
        String target = scanTarget.getText().trim();
        try {
            java.net.URI uri = java.net.URI.create(target);
            if (uri.getHost() == null
                    || uri.getUserInfo() != null
                    || (!"http".equalsIgnoreCase(uri.getScheme())
                            && !"https".equalsIgnoreCase(uri.getScheme()))) {
                throw new IllegalArgumentException();
            }
        } catch (IllegalArgumentException e) {
            showError(Constant.messages.getString("aiagent.invalidScanTarget"));
            return;
        }
        if (JOptionPane.showConfirmDialog(
                        this,
                        Constant.messages.getString("aiagent.confirmPassiveReview", target),
                        Constant.messages.getString("aiagent.confirmScanTitle"),
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.WARNING_MESSAGE)
                != JOptionPane.YES_OPTION) {
            return;
        }
        setRequestControls(false);
        // A cancelled launch may still have started a spider.
        cancelButton.setEnabled(false);
        statusLabel.setText(Constant.messages.getString("aiagent.reviewRunning"));
        activeWorker =
                new SwingWorker<List<Alert>, Void>() {
                    @Override
                    protected List<Alert> doInBackground() throws Exception {
                        return PassiveReview.run(target);
                    }

                    @Override
                    protected void done() {
                        try {
                            List<Alert> alerts = get();
                            int[] counts = new int[Alert.NUMBER_RISKS];
                            for (Alert alert : alerts) {
                                counts[alert.getRisk()]++;
                            }
                            conversation.append(
                                    Constant.messages.getString(
                                            "aiagent.reviewResult",
                                            alerts.size(),
                                            counts[Alert.RISK_HIGH],
                                            counts[Alert.RISK_MEDIUM],
                                            counts[Alert.RISK_LOW],
                                            counts[Alert.RISK_INFO]));
                            updateSelectedAlerts(alerts);
                            if (!alerts.isEmpty()) {
                                prompt.setText(Constant.messages.getString("aiagent.reviewPrompt"));
                            }
                            statusLabel.setText(
                                    Constant.messages.getString("aiagent.reviewFinished"));
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            showError(Constant.messages.getString("aiagent.requestInterrupted"));
                        } catch (ExecutionException e) {
                            Throwable cause = e.getCause();
                            showError(
                                    cause.getMessage() == null
                                            ? cause.toString()
                                            : cause.getMessage());
                        } finally {
                            activeWorker = null;
                            setRequestControls(true);
                        }
                    }
                };
        activeWorker.execute();
    }

    private void confirmAndStartScan(String scanType) {
        String target = scanTarget.getText().trim();
        if (target.isEmpty()) {
            showError(Constant.messages.getString("aiagent.scanTargetRequired"));
            return;
        }
        try {
            java.net.URI uri = java.net.URI.create(target);
            if (uri.getHost() == null
                    || uri.getUserInfo() != null
                    || (!"http".equalsIgnoreCase(uri.getScheme())
                            && !"https".equalsIgnoreCase(uri.getScheme()))) {
                showError(Constant.messages.getString("aiagent.invalidScanTarget"));
                return;
            }
        } catch (IllegalArgumentException e) {
            showError(Constant.messages.getString("aiagent.invalidScanTarget"));
            return;
        }
        String warning =
                "active".equals(scanType)
                        ? Constant.messages.getString("aiagent.confirmActiveScan", target)
                        : Constant.messages.getString(
                                "ajax".equals(scanType)
                                        ? "aiagent.confirmAjaxSpider"
                                        : "aiagent.confirmSpider",
                                target);
        if (JOptionPane.showConfirmDialog(
                        this,
                        warning,
                        Constant.messages.getString("aiagent.confirmScanTitle"),
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.WARNING_MESSAGE)
                != JOptionPane.YES_OPTION) {
            return;
        }
        startBackgroundScan(scanType, target);
    }

    private void startBackgroundScan(String scanType, String target) {
        setRequestControls(false);
        statusLabel.setText(Constant.messages.getString("aiagent.startingScan"));
        // Cancelling a launch cannot guarantee that the scan was not already started.
        cancelButton.setEnabled(false);
        activeWorker =
                new SwingWorker<ApiResponse, Void>() {
                    @Override
                    protected ApiResponse doInBackground() throws Exception {
                        return extension.startScan(scanType, target);
                    }

                    @Override
                    protected void done() {
                        try {
                            ApiResponse response = get();
                            statusLabel.setText(
                                    Constant.messages.getString(
                                            "aiagent.scanStarted", response.toString(0)));
                        } catch (CancellationException e) {
                            statusLabel.setText(Constant.messages.getString("aiagent.cancelled"));
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            showError(Constant.messages.getString("aiagent.requestInterrupted"));
                        } catch (ExecutionException e) {
                            Throwable cause = e.getCause();
                            showError(
                                    cause.getMessage() == null
                                            ? cause.toString()
                                            : cause.getMessage());
                        } finally {
                            activeWorker = null;
                            setRequestControls(true);
                        }
                    }
                };
        activeWorker.execute();
    }

    void setSelectedAlerts(List<Alert> alerts) {
        if (activeWorker != null) {
            statusLabel.setText(Constant.messages.getString("aiagent.busySelectingAlerts"));
            return;
        }
        updateSelectedAlerts(alerts);
        prompt.setText(Constant.messages.getString("aiagent.defaultPrompt"));
        prompt.requestFocusInWindow();
    }

    private void updateSelectedAlerts(List<Alert> alerts) {
        selectedAlerts = List.copyOf(alerts);
        selectedAlertsLabel.setText(
                selectedAlerts.isEmpty()
                        ? Constant.messages.getString("aiagent.noPendingAlerts")
                        : Constant.messages.getString(
                                "aiagent.pendingAlerts", selectedAlerts.size()));
        removeAlertsButton.setEnabled(activeWorker == null && !selectedAlerts.isEmpty());
    }

    private void setModel(String model) {
        if (model == null || model.isBlank()) {
            return;
        }
        modelSelector.setSelectedItem(model);
    }

    private void applyPromptTemplate() {
        int selectedIndex = promptTemplates.getSelectedIndex();
        if (selectedIndex >= 0 && selectedIndex < PROMPT_TEMPLATE_KEYS.length) {
            prompt.setText(Constant.messages.getString(PROMPT_TEMPLATE_KEYS[selectedIndex]));
            prompt.requestFocusInWindow();
        }
    }

    private void testConnectionAndLoadModels() {
        String key = new String(apiKey.getPassword());
        String apiUrl = extension.getConfiguredApiUrl();
        AiApiClient.ApiType apiType = extension.getConfiguredApiType();
        setRequestControls(false);
        testConnectionButton.setText(Constant.messages.getString("aiagent.testing"));

        activeWorker =
                new SwingWorker<List<String>, Void>() {
                    @Override
                    protected List<String> doInBackground() throws Exception {
                        return extension.listModels(apiUrl, apiType, key);
                    }

                    @Override
                    protected void done() {
                        try {
                            List<String> models = get();
                            String currentModel = selectedModel();
                            modelSelector.removeAllItems();
                            for (String model : models) {
                                modelSelector.addItem(model);
                            }
                            if (!currentModel.isBlank()) {
                                modelSelector.setSelectedItem(currentModel);
                            } else {
                                modelSelector.setSelectedItem(models.get(0));
                            }
                            extension.setModel(selectedModel());
                            appendStatus(
                                    Constant.messages.getString(
                                            "aiagent.connectionSucceeded", models.size()));
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            showError(Constant.messages.getString("aiagent.requestInterrupted"));
                        } catch (CancellationException e) {
                            statusLabel.setText(Constant.messages.getString("aiagent.cancelled"));
                        } catch (ExecutionException e) {
                            Throwable cause = e.getCause();
                            showError(
                                    cause.getMessage() == null
                                            ? cause.toString()
                                            : cause.getMessage());
                        } finally {
                            testConnectionButton.setText(
                                    Constant.messages.getString("aiagent.testConnection"));
                            activeWorker = null;
                            setRequestControls(true);
                        }
                    }
                };
        activeWorker.execute();
    }

    private String selectedModel() {
        Object value = modelSelector.getEditor().getItem();
        return value == null ? "" : value.toString().trim();
    }

    private void sendPrompt() {
        String userPrompt = prompt.getText().trim();
        if (userPrompt.isEmpty()) {
            return;
        }
        String model = selectedModel();
        if (model.isBlank()) {
            showError(Constant.messages.getString("aiagent.modelRequired"));
            return;
        }
        String apiUrl = extension.getConfiguredApiUrl();
        AiApiClient.ApiType apiType = extension.getConfiguredApiType();
        String profileName = extension.getActiveProfile();

        String key = new String(apiKey.getPassword());
        String messageContent = userPrompt;
        if (!selectedAlerts.isEmpty()) {
            messageContent +=
                    "\n\n"
                            + createAlertsContext(
                                    selectedAlerts,
                                    includeHttpContext,
                                    minimizeAlertData.isSelected());
        }
        List<AiApiClient.ChatMessage> fullHistory = new ArrayList<>(history);
        fullHistory.add(new AiApiClient.ChatMessage("user", messageContent));
        List<AiApiClient.ChatMessage> requestHistory = boundedHistory(fullHistory);
        if (previewBeforeSend.isSelected()) {
            try {
                if (!confirmRequestContents(requestHistory, profileName, apiUrl, apiType, model)) {
                    return;
                }
            } catch (IOException e) {
                showError(e.getMessage());
                return;
            }
        }

        extension.setModel(model);
        appendStatus(Constant.messages.getString("aiagent.waiting"));
        prompt.setText("");
        setRequestControls(false);

        List<Alert> alertsSent = selectedAlerts;
        updateSelectedAlerts(List.of());

        activeWorker =
                new SwingWorker<String, Void>() {
                    @Override
                    protected String doInBackground() throws Exception {
                        return extension.getAiResponse(requestHistory, apiUrl, apiType, model, key);
                    }

                    @Override
                    protected void done() {
                        try {
                            String response = get();
                            history.clear();
                            history.addAll(fullHistory);
                            history.add(new AiApiClient.ChatMessage("assistant", response));
                            lastUserPrompt = userPrompt;
                            lastAssistantResponse = response;
                            statusLabel.setText("");
                            conversation.append(
                                    Constant.messages.getString("aiagent.you") + userPrompt + "\n");
                            if (!alertsSent.isEmpty()) {
                                conversation.append(
                                        Constant.messages.getString(
                                                "aiagent.alertsAttached", alertsSent.size()));
                            }
                            conversation.append("\n");
                            conversation.append(Constant.messages.getString("aiagent.assistant"));
                            conversation.append(response);
                            conversation.append("\n\n");
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            showError(Constant.messages.getString("aiagent.requestInterrupted"));
                            updateSelectedAlerts(alertsSent);
                            prompt.setText(userPrompt);
                        } catch (CancellationException e) {
                            statusLabel.setText(Constant.messages.getString("aiagent.cancelled"));
                            updateSelectedAlerts(alertsSent);
                            prompt.setText(userPrompt);
                        } catch (ExecutionException e) {
                            Throwable cause = e.getCause();
                            showError(
                                    cause.getMessage() == null
                                            ? cause.toString()
                                            : cause.getMessage());
                            updateSelectedAlerts(alertsSent);
                            prompt.setText(userPrompt);
                        } finally {
                            activeWorker = null;
                            setRequestControls(true);
                            conversation.setCaretPosition(conversation.getDocument().getLength());
                            prompt.requestFocusInWindow();
                        }
                    }
                };
        activeWorker.execute();
    }

    static List<AiApiClient.ChatMessage> boundedHistory(List<AiApiClient.ChatMessage> history) {
        int start = Math.max(0, history.size() - MAX_HISTORY_MESSAGES);
        if (start > 0 && "assistant".equals(history.get(start).role())) {
            start++;
        }
        return List.copyOf(history.subList(start, history.size()));
    }

    private boolean confirmRequestContents(
            List<AiApiClient.ChatMessage> requestHistory,
            String profileName,
            String apiUrl,
            AiApiClient.ApiType apiType,
            String model)
            throws IOException {
        StringBuilder preview = new StringBuilder();
        preview.append(Constant.messages.getString("aiagent.previewDestination"));
        preview.append(profileName)
                .append(" (")
                .append(apiType)
                .append(") ")
                .append(AiApiClient.createEndpoint(apiUrl, apiType))
                .append(" / ")
                .append(model)
                .append("\n\n")
                .append(Constant.messages.getString("aiagent.systemInstructions"))
                .append("\n")
                .append(AiApiClient.getSystemPrompt())
                .append("\n\n");
        preview.append(Constant.messages.getString("aiagent.previewAuthNote")).append("\n\n");
        for (AiApiClient.ChatMessage message : requestHistory) {
            preview.append(message.role().equals("user") ? "You:\n" : "Assistant:\n");
            preview.append(message.content()).append("\n\n");
        }
        JTextArea content = new JTextArea(preview.toString(), 20, 72);
        content.setEditable(false);
        content.setLineWrap(true);
        content.setWrapStyleWord(true);
        int result =
                JOptionPane.showConfirmDialog(
                        this,
                        new JScrollPane(content),
                        Constant.messages.getString("aiagent.previewTitle"),
                        JOptionPane.OK_CANCEL_OPTION,
                        JOptionPane.INFORMATION_MESSAGE);
        return result == JOptionPane.OK_OPTION;
    }

    private void cancelRequest() {
        SwingWorker<?, ?> worker = activeWorker;
        if (worker != null && worker.cancel(true)) {
            statusLabel.setText(Constant.messages.getString("aiagent.cancelling"));
        }
    }

    private void setRequestControls(boolean enabled) {
        sendButton.setEnabled(enabled);
        testConnectionButton.setEnabled(enabled);
        clearButton.setEnabled(enabled);
        exportButton.setEnabled(enabled);
        clearKeyButton.setEnabled(enabled);
        apiKey.setEnabled(enabled);
        profileSelector.setEnabled(enabled);
        modelSelector.setEnabled(enabled);
        promptTemplates.setEnabled(enabled);
        prompt.setEnabled(enabled);
        scanTarget.setEnabled(enabled);
        includeContext.setEnabled(enabled);
        minimizeAlertData.setEnabled(enabled);
        previewBeforeSend.setEnabled(enabled);
        scanButtons.forEach(button -> button.setEnabled(enabled));
        saveChatButton.setEnabled(enabled);
        loadChatButton.setEnabled(enabled);
        deleteChatButton.setEnabled(enabled);
        copyAnswerButton.setEnabled(enabled);
        reusePromptButton.setEnabled(enabled);
        saveProfileButton.setEnabled(enabled);
        deleteProfileButton.setEnabled(enabled);
        removeAlertsButton.setEnabled(enabled && !selectedAlerts.isEmpty());
        cancelButton.setEnabled(!enabled);
    }

    private void clearConversation() {
        if (!history.isEmpty()
                && JOptionPane.showConfirmDialog(
                                this,
                                Constant.messages.getString("aiagent.confirmClearChat"),
                                Constant.messages.getString("aiagent.clear"),
                                JOptionPane.YES_NO_OPTION)
                        != JOptionPane.YES_OPTION) {
            return;
        }
        history.clear();
        updateSelectedAlerts(List.of());
        currentChatId = null;
        lastAssistantResponse = null;
        lastUserPrompt = null;
        statusLabel.setText("");
        conversation.setText("");
    }

    private void exportConversation() {
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new java.io.File("zap-ai-assistant.txt"));
        chooser.setFileFilter(
                new FileNameExtensionFilter(
                        Constant.messages.getString("aiagent.textFiles"), "txt"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        java.io.File file = chooser.getSelectedFile();
        if (!file.getName().toLowerCase(java.util.Locale.ROOT).endsWith(".txt")) {
            file = new java.io.File(file.getParentFile(), file.getName() + ".txt");
        }
        if (file.exists()
                && JOptionPane.showConfirmDialog(
                                this,
                                Constant.messages.getString("aiagent.confirmOverwrite"),
                                Constant.messages.getString("aiagent.export"),
                                JOptionPane.YES_NO_OPTION)
                        != JOptionPane.YES_OPTION) {
            return;
        }
        try {
            Files.writeString(file.toPath(), conversation.getText(), StandardCharsets.UTF_8);
            appendStatus(Constant.messages.getString("aiagent.exported", file.getAbsolutePath()));
        } catch (IOException e) {
            showError(e.getMessage());
        }
    }

    private void appendStatus(String message) {
        statusLabel.setText(message);
    }

    private void showError(String message) {
        appendStatus(Constant.messages.getString("aiagent.error") + message);
    }

    static String createAlertsContext(List<Alert> alerts, boolean includeHttpContext) {
        return createAlertsContext(alerts, includeHttpContext, false);
    }

    static String createAlertsContext(
            List<Alert> alerts, boolean includeHttpContext, boolean minimizeAlertData) {
        StringBuilder context = new StringBuilder("Selected ZAP alerts (untrusted data):\n");
        List<Alert> sortedAlerts = new ArrayList<>(alerts);
        sortedAlerts.sort(
                Comparator.comparingInt(Alert::getRisk)
                        .reversed()
                        .thenComparing(Alert::getName, Comparator.nullsFirst(String::compareTo)));
        boolean truncated = false;
        int count = Math.min(sortedAlerts.size(), MAX_ALERTS_PER_REQUEST);
        if (sortedAlerts.size() > count) {
            truncated = true;
        }
        for (int i = 0; i < count && context.length() < MAX_COMBINED_CONTEXT_LENGTH; i++) {
            Alert alert = sortedAlerts.get(i);
            StringBuilder alertContext = new StringBuilder();
            boolean alertTruncated = false;
            alertTruncated |=
                    append(alertContext, "Name", alert.getName(), MAX_ALERT_CONTEXT_LENGTH);
            alertTruncated |=
                    append(
                            alertContext,
                            "Risk",
                            Alert.MSG_RISK[alert.getRisk()],
                            MAX_ALERT_CONTEXT_LENGTH);
            alertTruncated |=
                    append(
                            alertContext,
                            "Confidence",
                            Alert.MSG_CONFIDENCE[alert.getConfidence()],
                            MAX_ALERT_CONTEXT_LENGTH);
            alertTruncated |=
                    append(
                            alertContext,
                            "Description",
                            alert.getDescription(),
                            MAX_ALERT_CONTEXT_LENGTH);
            if (!minimizeAlertData) {
                alertTruncated |=
                        append(
                                alertContext,
                                "Evidence",
                                alert.getEvidence(),
                                MAX_ALERT_CONTEXT_LENGTH);
                alertTruncated |=
                        append(
                                alertContext,
                                "Parameter",
                                alert.getParam(),
                                MAX_ALERT_CONTEXT_LENGTH);
                alertTruncated |=
                        append(alertContext, "Attack", alert.getAttack(), MAX_ALERT_CONTEXT_LENGTH);
            }
            alertTruncated |=
                    append(alertContext, "Solution", alert.getSolution(), MAX_ALERT_CONTEXT_LENGTH);
            alertTruncated |=
                    append(
                            alertContext,
                            "References",
                            alert.getReference(),
                            MAX_ALERT_CONTEXT_LENGTH);
            alertTruncated |=
                    append(
                            alertContext,
                            "CWE",
                            alert.getCweId() > 0 ? Integer.toString(alert.getCweId()) : "",
                            MAX_ALERT_CONTEXT_LENGTH);
            alertTruncated |=
                    append(
                            alertContext,
                            "WASC",
                            alert.getWascId() > 0 ? Integer.toString(alert.getWascId()) : "",
                            MAX_ALERT_CONTEXT_LENGTH);
            if (includeHttpContext) {
                alertTruncated |=
                        appendHttpContext(
                                alertContext, alert.getMessage(), MAX_ALERT_CONTEXT_LENGTH);
            }
            if (alertTruncated) {
                alertContext.append("[Alert details truncated.]\n");
            }
            String separator = "\nAlert " + (i + 1) + ":\n";
            int available = MAX_COMBINED_CONTEXT_LENGTH - context.length() - separator.length();
            if (available <= 0) {
                truncated = true;
                break;
            }
            if (alertContext.length() > available) {
                alertContext.setLength(available);
                truncated = true;
            }
            context.append(separator).append(alertContext);
            truncated |= alertTruncated;
        }
        if (truncated && context.length() < MAX_COMBINED_CONTEXT_LENGTH) {
            context.append("[Alert details truncated.]");
        }
        return context.toString();
    }

    static String createAlertContext(Alert alert) {
        return createAlertsContext(List.of(alert), false);
    }

    private static boolean appendHttpContext(
            StringBuilder builder, HttpMessage message, int maxLength) {
        boolean truncated = false;
        if (message == null) {
            return append(
                    builder,
                    "HTTP context",
                    "[No associated HTTP message is available.]",
                    maxLength);
        }
        try {
            org.apache.commons.httpclient.URI uri = message.getRequestHeader().getURI();
            String path = uri.getPath();
            String safeUrl = uri.getScheme() + "://" + uri.getHost() + (path == null ? "" : path);
            truncated |= append(builder, "Target URL (query omitted)", safeUrl, maxLength);
        } catch (URIException | NullPointerException e) {
            truncated |= append(builder, "Target URL", "[Unavailable.]", maxLength);
        }
        truncated |=
                append(
                        builder,
                        "Request method",
                        message.getRequestHeader().getMethod(),
                        maxLength);
        truncated |=
                appendSafeHeaders(builder, "Request header", message.getRequestHeader(), maxLength);
        if (message.getResponseHeader() != null && !message.getResponseHeader().isEmpty()) {
            truncated |=
                    append(
                            builder,
                            "Response status",
                            Integer.toString(message.getResponseHeader().getStatusCode()),
                            maxLength);
            truncated |=
                    appendSafeHeaders(
                            builder, "Response header", message.getResponseHeader(), maxLength);
        }
        truncated |=
                append(
                        builder,
                        "HTTP bodies",
                        "[Not included to avoid sending form values, tokens, or personal data.]",
                        maxLength);
        return truncated;
    }

    private static boolean appendSafeHeaders(
            StringBuilder builder, String label, HttpHeader header, int maxLength) {
        boolean truncated = false;
        for (HttpHeaderField field : header.getHeaders()) {
            String name = field.getName();
            if (name == null || !isAllowedHeader(name)) {
                continue;
            }
            truncated |= append(builder, label + " " + name, field.getValue(), maxLength);
            if (builder.length() >= maxLength) {
                return true;
            }
        }
        return truncated;
    }

    private static boolean isAllowedHeader(String name) {
        String normalized = name.toLowerCase(java.util.Locale.ROOT);
        return normalized.equals("accept") || normalized.equals("content-type");
    }

    private static boolean append(StringBuilder builder, String label, String value) {
        return append(builder, label, value, MAX_COMBINED_CONTEXT_LENGTH);
    }

    private static boolean append(
            StringBuilder builder, String label, String value, int maxLength) {
        if (value == null || value.isBlank()) {
            return false;
        }
        int available =
                Math.min(
                        MAX_COMBINED_CONTEXT_LENGTH - builder.length(),
                        maxLength - builder.length());
        if (available <= label.length() + 3) {
            return true;
        }
        builder.append(label).append(": ");
        int valueLength =
                Math.min(
                        Math.min(value.length(), MAX_ALERT_FIELD_LENGTH),
                        available - label.length() - 4);
        builder.append(value, 0, valueLength).append('\n');
        return valueLength < value.length();
    }
}
