package ua.kpi.comsys.streams;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import static org.junit.jupiter.api.Assertions.*;

@Timeout(2)
class SecurityLogAnalyzerTest {
    private static final LocalDateTime START = LocalDateTime.of(2026, 1, 1, 0, 0);
    private final SecurityLogAnalyzer analyzer = new SecurityLogAnalyzer();

    private SecurityLog log(String ip, String level, int second) {
        return new SecurityLog(ip, level, "test", START.plusSeconds(second));
    }

    @Test
    void findsFirstCriticalInInfiniteStream() {
        var events = Stream.iterate(0, i -> i + 1)
                .map(i -> log("A", i >= 3 ? "CRITICAL" : "INFO", i));
        assertEquals(Optional.of(log("A", "CRITICAL", 3)), analyzer.findFirstCriticalEvent(events));
    }

    @Test
    void finiteStreamWithoutExactMatch() {
        assertTrue(analyzer.findFirstCriticalEvent(Stream.of(log("A", "critical", 0))).isEmpty());
    }

    @Test
    void excludesDeadlineFromInfiniteTimeline() {
        var events = Stream.iterate(0, i -> i + 1).map(i -> log("A", "INFO", i));
        assertEquals(List.of(log("A", "INFO", 0), log("A", "INFO", 1)),
                analyzer.getLogsBeforeDeadline(events, START.plusSeconds(2)));
    }

    @Test
    void stopsAtFirstLateEvent() {
        assertTrue(analyzer.getLogsBeforeDeadline(
                Stream.of(log("A", "INFO", 1), log("A", "INFO", -1)), START).isEmpty());
    }

    @Test
    void reportsOncePerRunAndStopsAtLimit() {
        var events = Stream.iterate(0, i -> i + 1).map(i -> {
            if (i > 6) {
                throw new AssertionError("Read beyond second qualifying run");
            }
            return log(i == 4 ? "B" : "A", "INFO", i);
        });
        assertEquals(List.of("A", "A"), analyzer.detectIpBursts(events, 2, 2));
    }

    @Test
    void thresholdOneAndShortRuns() {
        var event = log("A", "INFO", 0);
        assertEquals(List.of("A"), analyzer.detectIpBursts(Stream.generate(() -> event), 1, 1));
        assertTrue(analyzer.detectIpBursts(Stream.of(event), 2, 1).isEmpty());
    }

    @Test
    void rejectsMissingArgumentsAndInvalidLimits() {
        assertThrows(IllegalArgumentException.class, () -> analyzer.findFirstCriticalEvent(null));
        assertThrows(IllegalArgumentException.class, () -> analyzer.getLogsBeforeDeadline(null, START));
        assertThrows(IllegalArgumentException.class, () -> analyzer.getLogsBeforeDeadline(Stream.empty(), null));
        assertThrows(IllegalArgumentException.class, () -> analyzer.detectIpBursts(null, 1, 1));
        for (int invalid : new int[]{0, -1}) {
            assertThrows(IllegalArgumentException.class, () -> analyzer.detectIpBursts(Stream.empty(), invalid, 1));
            assertThrows(IllegalArgumentException.class, () -> analyzer.detectIpBursts(Stream.empty(), 1, invalid));
        }
    }
}
