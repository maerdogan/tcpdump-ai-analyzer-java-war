package io.pcapanalyzer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** A pooled connection reused as the server closed it. The capture comes from tools/gen_stale.py. */
class StaleConnectionTest {
    @Test
    @SuppressWarnings("unchecked")
    void onlyReusedConnectionsClosedAtOnceAreStale() throws Exception {
        String binary = System.getenv().getOrDefault("PCAP_ANALYZER_TSHARK", "tshark");
        assumeTrue(Tools.available(binary), "tshark is not installed");
        Map<String, Object> result = Analysis.run(new TShark(binary), Path.of(StaleConnectionTest.class.getResource("/stale.pcap").toURI()), null, 120);

        List<String> causes = ((List<Map<String, Object>>) result.get("transactions")).stream()
                .filter(t -> "/api/last".equals(t.get("uri")))
                .sorted((a, b) -> ((Number) a.get("stream")).intValue() - ((Number) b.get("stream")).intValue())
                .map(t -> (String) t.get("cause")).toList();
        assertEquals(List.of("stale_connection", "stale_connection", "no_response", "connection_reset"), causes);
        Map<String, Object> issue = ((List<Map<String, Object>>) result.get("issues")).stream()
                .filter(i -> "stale_connection".equals(i.get("key"))).findFirst().orElseThrow();
        assertEquals(2L, ((Number) issue.get("count")).longValue());
    }
}
