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
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import net.sf.json.JSONObject;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.db.TableAlert;
import org.parosproxy.paros.model.Model;
import org.zaproxy.zap.extension.api.API;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseElement;

final class PassiveReview {
    private static final long TIMEOUT_NANOS = Duration.ofMinutes(10).toNanos();

    private PassiveReview() {}

    static List<Alert> run(String target) throws IOException, ApiException, InterruptedException {
        URI uri = URI.create(target);
        ApiImplementor spider = implementor("spider");
        ApiImplementor passive = implementor("pscan");
        JSONObject params = new JSONObject();
        params.put("url", target);
        params.put("recurse", "true");
        params.put("subtreeOnly", "true");
        String scanId = element(spider.handleApiAction("scan", params));
        JSONObject scanParams = new JSONObject();
        scanParams.put("scanId", scanId);
        long deadline = System.nanoTime() + TIMEOUT_NANOS;
        boolean spiderFinished = false;
        try {
            while (number(spider.handleApiView("status", scanParams)) < 100) {
                waitForProgress(deadline);
            }
            spiderFinished = true;
            while (number(passive.handleApiView("recordsToScan", new JSONObject())) > 0) {
                waitForProgress(deadline);
            }
        } finally {
            if (!spiderFinished) {
                try {
                    spider.handleApiAction("stop", scanParams);
                } catch (ApiException ignored) {
                    // The scan might already have stopped.
                }
            }
        }
        try {
            TableAlert table = Model.getSingleton().getDb().getTableAlert();
            List<Alert> alerts = new ArrayList<>();
            for (int id : table.getAlertList()) {
                Alert alert = new Alert(table.read(id));
                if (alert.getConfidence() != Alert.CONFIDENCE_FALSE_POSITIVE
                        && sameOrigin(uri, alert.getUri())) {
                    alerts.add(alert);
                }
            }
            alerts.sort(Comparator.comparingInt(Alert::getRisk).reversed());
            return alerts;
        } catch (DatabaseException e) {
            throw new IOException("Could not read ZAP alerts.", e);
        }
    }

    static boolean sameOrigin(URI target, String value) {
        try {
            URI other = URI.create(value);
            return target.getScheme().equalsIgnoreCase(other.getScheme())
                    && target.getHost().equalsIgnoreCase(other.getHost())
                    && port(target) == port(other);
        } catch (IllegalArgumentException | NullPointerException e) {
            return false;
        }
    }

    private static int port(URI uri) {
        return uri.getPort() >= 0
                ? uri.getPort()
                : "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }

    private static void waitForProgress(long deadline) throws IOException, InterruptedException {
        if (System.nanoTime() >= deadline) {
            throw new IOException("The review timed out while waiting for scanning to finish.");
        }
        Thread.sleep(1000);
    }

    private static ApiImplementor implementor(String prefix) throws IOException {
        ApiImplementor api = API.getInstance().getImplementors().get(prefix);
        if (api == null) {
            throw new IOException("The required " + prefix + " add-on is not available.");
        }
        return api;
    }

    private static String element(ApiResponse response) throws IOException {
        if (response instanceof ApiResponseElement value && value.getValue() != null) {
            return value.getValue();
        }
        throw new IOException("ZAP returned an unexpected scan response.");
    }

    private static int number(ApiResponse response) throws IOException {
        try {
            return Integer.parseInt(element(response));
        } catch (NumberFormatException e) {
            throw new IOException("ZAP returned an unexpected scan status.", e);
        }
    }
}
