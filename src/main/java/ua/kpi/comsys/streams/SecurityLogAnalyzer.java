package ua.kpi.comsys.streams;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Gatherer;
import java.util.stream.Stream;

public class SecurityLogAnalyzer {
    public Optional<SecurityLog> findFirstCriticalEvent(Stream<SecurityLog> stream) {
        return sequential(stream)
                .filter(log -> "CRITICAL".equals(log.severityLevel()))
                .findFirst();
    }

    public List<SecurityLog> getLogsBeforeDeadline(Stream<SecurityLog> stream,
                                                   LocalDateTime deadline) {
        if (deadline == null) {
            throw new IllegalArgumentException("deadline cannot be null");
        }
        return sequential(stream)
                .takeWhile(log -> log.timestamp().isBefore(deadline))
                .toList();
    }

    public List<String> detectIpBursts(Stream<SecurityLog> stream, int burstThreshold,
                                       int maxIpsToReport) {
        if (burstThreshold <= 0 || maxIpsToReport <= 0) {
            throw new IllegalArgumentException("Both limits must be positive");
        }

        Gatherer<SecurityLog, Run, String> bursts = Gatherer.ofSequential(
                Run::new,
                (run, log, downstream) -> {
                    if (!Objects.equals(run.ip, log.ipAddress())) {
                        run.ip = log.ipAddress();
                        run.count = 0;
                    }
                    if (run.count < burstThreshold && ++run.count == burstThreshold) {
                        return downstream.push(run.ip);
                    }
                    return true;
                });

        return sequential(stream).gather(bursts).limit(maxIpsToReport).toList();
    }

    private static Stream<SecurityLog> sequential(Stream<SecurityLog> stream) {
        if (stream == null) {
            throw new IllegalArgumentException("stream cannot be null");
        }
        return stream.sequential();
    }

    private static final class Run {
        String ip;
        int count;
    }
}
