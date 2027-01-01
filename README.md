# ZAP with AI Assistant

This experimental, independent ZAP-based project adds an AI Assistant to the Zed Attack Proxy (ZAP). It is not an official ZAP release.

## AI Assistant

- Connect to an OpenAI-compatible or Anthropic API. Configure the API format, base URL, and model in **Tools > Options > AI Assistant**, and use provider profiles to save and switch between settings. Enter the API key in the assistant panel; it stays in memory and is not saved. Use HTTPS for remote providers.
- Ask the assistant to explain selected alerts, assess their impact and priority, or suggest validation and remediation steps. Its responses are advisory and should be reviewed.
- See how many alerts are attached to the next message and remove them before sending. Earlier conversation messages may still contain alert details; clearing the conversation removes them from future requests.
- Test the provider connection and load available models without losing a manually entered model ID. If a request fails or is cancelled, the prompt and selected alerts remain available for retry.
- Review the prompt and chat context before sending. You can minimize alert data and optionally include HTTP metadata. Only Accept and Content-Type headers are included; request and response bodies and query strings are excluded. Paths, included header values, and alert fields can still contain sensitive data. Information you send is shared with the configured provider.
- The assistant limits the recent conversation sent with each request while retaining the full conversation for saving. It asks for confirmation before clearing a conversation and uses a temporary file when updating a saved chat. If a saved chat is damaged, other chats remain accessible and the error is logged. Saved chats are stored locally in plaintext and can contain prompts, alert data, and AI responses. API keys are not included.
- Reusing a prompt from a newly saved chat restores the question without automatically adding the alert data that accompanied it. For older saved chats, reuse is unavailable until you send a new message.
- The AI cannot start scans. Enter a target URL and choose **Review URL** to spider it, wait for passive checks, and see a local alert count; the highest-risk alerts are attached for an optional AI explanation. The summary includes existing alerts for the same origin, and the passive scanner queue includes all ZAP traffic. Spidering makes requests and follows your ZAP spider settings. Separate controls also launch a spider, active scan, or AJAX spider. Each launch requires explicit confirmation. Scan only systems you are authorized to test.

## Configure a provider

1. Open **Tools > AI Assistant** and select **Save profile**. Enter a profile name, API format, base URL, and optional model ID.
2. Enter your provider API key in the assistant panel. Select **Test connection** to load available models, then choose one from the Model list or enter its ID manually. The key is held in memory and is not saved in the profile.
3. Enter a question and select **Send**. Review the request preview before sharing it with the provider.

For example, Amazon Bedrock Mantle supports the **OpenAI-compatible** format with `https://bedrock-mantle.us-east-1.api.aws/v1` and an Amazon Bedrock API key. Model availability, permissions, and the required API path depend on the model; consult the [AWS Chat Completions documentation](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-chat-completions.html). The assistant uses API keys; it does not sign requests using AWS credentials.

## Review a URL

1. Enter an authorized target in the **Scan target** field and select **Review URL**.
2. Confirm the spider launch. ZAP discovers pages using its current spider settings and waits for the passive scan queue to finish, with a ten-minute timeout. It does not run an active scan as part of this workflow.
3. Read the local counts by risk. Results may include existing alerts from the same scheme, host, and port; they are not limited to findings created by this run. Passive scanning settings and other traffic in ZAP affect the results.
4. To get an AI explanation, review the selected alerts and press **Send**. At most ten highest-risk alerts are sent, subject to the preview and data-minimization settings. Nothing is sent to the provider automatically.

## Build and run

Install a Java 17 or newer JDK, then use the Gradle wrapper:

```sh
./gradlew :zap:run                 # Run from source
./gradlew :zap:distCrossplatform   # Build a cross-platform ZIP
./gradlew :zap:test --tests 'org.zaproxy.zap.extension.aiagent.*'  # Test the assistant
```

On Windows, use `gradlew.bat`. The distribution is written to `zap/build/distributions/`. SNAPSHOT distributions may need compatible ZAP add-ons, including `callhome` and `network`, in their `plugin/` directory. To bundle add-ons when building a SNAPSHOT, place them in `zap/src/main/dist/plugin/` first. See [BUILDING.md](BUILDING.md) for more build options.

## License

ZAP is licensed under the [Apache License, Version 2.0](LICENSE). See [LEGALNOTICE.md](LEGALNOTICE.md) for additional attribution and notices.
