# ZAP with AI Assistant

This experimental, independent ZAP-based project adds an AI Assistant to the Zed Attack Proxy (ZAP). It is not an official ZAP release.

## AI Assistant

- Connect to an OpenAI-compatible or Anthropic API. Configure the API format, base URL, and model in **Tools > Options > AI Assistant**, and use provider profiles to save and switch between settings. Enter the API key in the assistant panel; it stays in memory and is not saved. Use HTTPS for remote providers.
- Ask the assistant to explain selected alerts, assess their impact and priority, or suggest validation and remediation steps. Its responses are advisory and should be reviewed.
- See how many alerts are attached to the next message and remove them before sending. Earlier conversation messages may still contain alert details; clearing the conversation removes them from future requests.
- Test the provider connection and load available models without losing a manually entered model ID. If a request fails or is cancelled, the prompt and selected alerts remain available for retry.
- Review the prompt and chat context before sending. You can minimize alert data and optionally include HTTP metadata. Request and response bodies, query strings, cookies, authorization, and credential-like headers are excluded from that HTTP context. Information you send is shared with the configured provider.
- The assistant limits the recent conversation sent with each request while retaining the full conversation for saving. It asks for confirmation before clearing a conversation and uses a temporary file when updating a saved chat. If a saved chat is damaged, other chats remain accessible and the error is logged. Saved chats are stored locally in plaintext and can contain prompts, alert data, and AI responses. API keys are not included.
- The AI cannot start scans. Separate controls let you manually enter a target URL and launch a spider, active scan, or AJAX spider; each launch requires explicit confirmation. Scan only systems you are authorized to test.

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
