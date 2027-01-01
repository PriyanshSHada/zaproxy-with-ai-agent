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

import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JTextField;
import javax.swing.border.EmptyBorder;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.view.AbstractParamPanel;

@SuppressWarnings("serial")
public class OptionsAiAgentPanel extends AbstractParamPanel {

    private final JTextField apiUrl = new JTextField(48);
    private final JTextField model = new JTextField(32);
    private final JComboBox<AiApiClient.ApiType> apiType =
            new JComboBox<>(AiApiClient.ApiType.values());

    public OptionsAiAgentPanel() {
        setName(Constant.messages.getString("aiagent.options.name"));
        setLayout(new GridBagLayout());
        setBorder(new EmptyBorder(8, 8, 8, 8));

        GridBagConstraints constraints = new GridBagConstraints();
        constraints.anchor = GridBagConstraints.WEST;
        constraints.insets = new java.awt.Insets(4, 4, 4, 4);
        constraints.gridx = 0;
        constraints.gridy = 0;
        add(new JLabel(Constant.messages.getString("aiagent.options.apiType")), constraints);
        constraints.gridx = 1;
        add(apiType, constraints);

        constraints.gridx = 0;
        constraints.gridy++;
        add(new JLabel(Constant.messages.getString("aiagent.options.apiUrl")), constraints);
        constraints.gridx = 1;
        add(apiUrl, constraints);

        constraints.gridx = 0;
        constraints.gridy++;
        add(new JLabel(Constant.messages.getString("aiagent.options.model")), constraints);
        constraints.gridx = 1;
        add(model, constraints);

        constraints.gridx = 1;
        constraints.gridy++;
        constraints.fill = GridBagConstraints.HORIZONTAL;
        add(new JLabel(Constant.messages.getString("aiagent.options.note")), constraints);
    }

    @Override
    public void initParam(Object obj) {
        AiAgentParam param = ((OptionsParam) obj).getParamSet(AiAgentParam.class);
        apiUrl.setText(param.getApiUrl());
        model.setText(param.getModel());
        apiType.setSelectedItem(param.getApiType());
    }

    @Override
    public void saveParam(Object obj) {
        AiAgentParam param = ((OptionsParam) obj).getParamSet(AiAgentParam.class);
        param.setApiUrl(apiUrl.getText());
        param.setModel(model.getText());
        param.setApiType((AiApiClient.ApiType) apiType.getSelectedItem());
    }

    @Override
    public String getHelpIndex() {
        return "ui.dialogs.options.aiagent";
    }
}
