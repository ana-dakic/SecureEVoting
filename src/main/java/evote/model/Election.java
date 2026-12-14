package evote.model;

import java.io.Serializable;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class Election implements Serializable {
    public enum Status { UPCOMING, ACTIVE, FINISHED, COUNTED }

    private final String id;
    private final String organizerUserId;
    private final String title;
    private final String description;
    private final long startEpochMillis;
    private final long endEpochMillis;
    private final List<String> options;
    private final long createdAtEpochMillis;
    private boolean counted;
    private String resultReportPath;
    private String resultSignaturePath;

    public Election(String id,
                    String organizerUserId,
                    String title,
                    String description,
                    long startEpochMillis,
                    long endEpochMillis,
                    List<String> options) {
        this.id = id;
        this.organizerUserId = organizerUserId;
        this.title = title;
        this.description = description;
        this.startEpochMillis = startEpochMillis;
        this.endEpochMillis = endEpochMillis;
        this.options = new ArrayList<>(options);
        this.createdAtEpochMillis = System.currentTimeMillis();
    }

    public String getId() { return id; }
    public String getOrganizerUserId() { return organizerUserId; }
    public String getTitle() { return title; }
    public String getDescription() { return description; }
    public long getStartEpochMillis() { return startEpochMillis; }
    public long getEndEpochMillis() { return endEpochMillis; }
    public List<String> getOptions() { return Collections.unmodifiableList(options); }
    public long getCreatedAtEpochMillis() { return createdAtEpochMillis; }
    public boolean isCounted() { return counted; }
    public String getResultReportPath() { return resultReportPath; }
    public String getResultSignaturePath() { return resultSignaturePath; }

    public Status getStatus() {
        long now = System.currentTimeMillis();
        if (counted) return Status.COUNTED;
        if (now < startEpochMillis) return Status.UPCOMING;
        if (now <= endEpochMillis) return Status.ACTIVE;
        return Status.FINISHED;
    }

    public void markCounted(String reportPath, String signaturePath) {
        this.counted = true;
        this.resultReportPath = reportPath;
        this.resultSignaturePath = signaturePath;
    }

    public String intervalText() {
        return Instant.ofEpochMilli(startEpochMillis) + " - " + Instant.ofEpochMilli(endEpochMillis);
    }
}
