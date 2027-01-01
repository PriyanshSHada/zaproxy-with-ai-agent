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
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import org.parosproxy.paros.core.scanner.Alert;
import org.zaproxy.zap.extension.alert.PopupMenuItemAlert;

@SuppressWarnings("serial")
final class PopupMenuExplainWithAi extends PopupMenuItemAlert {

    private final ExtensionAiAgent extension;

    PopupMenuExplainWithAi(ExtensionAiAgent extension) {
        super(org.parosproxy.paros.Constant.messages.getString("aiagent.alertMenu"), true);
        this.extension = extension;
    }

    @Override
    protected void performAction(Alert alert) {
        extension.openAssistant(List.of(alert));
    }

    @Override
    protected void performActions(Set<Alert> alerts) {
        List<Alert> sortedAlerts = new ArrayList<>(alerts);
        sortedAlerts.sort(
                Comparator.comparingInt(Alert::getRisk)
                        .reversed()
                        .thenComparing(Alert::getName, Comparator.nullsFirst(String::compareTo)));
        extension.openAssistant(sortedAlerts);
    }
}
