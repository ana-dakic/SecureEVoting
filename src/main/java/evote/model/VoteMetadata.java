package evote.model;

import java.io.Serializable;
import java.util.Arrays;

public class VoteMetadata implements Serializable {
    private final String voteId;
    private final String electionId;
    private final String voterTag;
    private final String certificateFingerprint;
    private final long timestampEpochMillis;
    private final String receipt;
    private final byte[] hmac;

    public VoteMetadata(String voteId,
                        String electionId,
                        String voterTag,
                        String certificateFingerprint,
                        long timestampEpochMillis,
                        String receipt,
                        byte[] hmac) {
        this.voteId = voteId;
        this.electionId = electionId;
        this.voterTag = voterTag;
        this.certificateFingerprint = certificateFingerprint;
        this.timestampEpochMillis = timestampEpochMillis;
        this.receipt = receipt;
        this.hmac = Arrays.copyOf(hmac, hmac.length);
    }

    public String getVoteId() { return voteId; }
    public String getElectionId() { return electionId; }
    public String getVoterTag() { return voterTag; }
    public String getCertificateFingerprint() { return certificateFingerprint; }
    public long getTimestampEpochMillis() { return timestampEpochMillis; }
    public String getReceipt() { return receipt; }
    public byte[] getHmac() { return Arrays.copyOf(hmac, hmac.length); }
}
