package io.pcapanalyzer;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

/** The checks Ai.problem() makes before the AI settings are saved. opencode resolves -m as <provider-id>/<model-id>, so the model's prefix must be a provider defined in the configuration. */
class AiProblemTest {

    private static final String CORP_CONFIG = "{\"$schema\":\"https://opencode.ai/config.json\","
        + "\"provider\":{\"corp\":{\"npm\":\"@ai-sdk/openai-compatible\",\"name\":\"Company LLM\","
        + "\"options\":{\"baseURL\":\"https://example.test/v1\",\"headers\":{\"x-api-key\":\"k\"}},"
        + "\"models\":{\"m\":{\"name\":\"m\"}}}}}";

    @Test
    void acceptsMatchingProvider() {
        assertNull(Ai.problem("opencode", CORP_CONFIG, "corp/m"));
        assertNull(Ai.problem("opencode", CORP_CONFIG, null));
    }

    @Test
    void rejectsUnknownTool() {
        assertEquals("Choose one of the listed AI tools.", Ai.problem("ollama", "{}", null));
    }

    @Test
    void rejectsInvalidJson() {
        assertEquals("The configuration is not valid JSON.", Ai.problem("opencode", "{oops", null));
    }

    @Test
    void rejectsNonObjectConfig() {
        assertEquals("The configuration must be a JSON object, such as {\"model\": \"provider/model\"}.", Ai.problem("opencode", "[1]", null));
    }

    @Test
    void rejectsBadModelShape() {
        assertEquals("The model must look like provider/model.", Ai.problem("opencode", "{}", "no-slash"));
        assertEquals("The model must look like provider/model.", Ai.problem("opencode", "{\"model\":\"x\"}", null));
    }

    @Test
    void rejectsModelWithUndefinedProvider() {
        // the model's prefix must be a provider defined in the configuration: "other" is not, "corp" is
        String problem = Ai.problem("opencode", CORP_CONFIG, "other/m");
        assertNotNull(problem);
        assertTrue(problem.startsWith("The model must start with a provider id that is defined in this configuration"));
        assertTrue(problem.contains("corp"), "the message names the defined providers");
    }

    @Test
    void modelFormValueWinsOverConfigModel() {
        // the form's model replaces the configuration's "model" key, so it is the one checked
        String config = "{\"model\":\"corp/m\",\"provider\":{\"corp\":{}}}";
        assertNotNull(Ai.problem("opencode", config, "other/m"));
        assertNull(Ai.problem("opencode", config, "corp/m"));
    }

    @Test
    void skipsProviderCheckWhenConfigHasNoProviders() {
        // providers may come from elsewhere (the OPENCODE_CONFIG file), so a configuration without them is not checked
        assertNull(Ai.problem("opencode", "{\"model\":\"corp/m\"}", "corp/m"));
    }
}
