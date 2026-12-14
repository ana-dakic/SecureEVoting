package evote.model;

import java.io.Serializable;
import java.util.Arrays;

public class VoteEnvelope implements Serializable {
    private final String voteId;
    private final String electionId;
    private final byte[] iv;
    private final byte[] ciphertext;
    private final byte[] encryptedSymmetricKey;
    private final byte[] signature;

    public VoteEnvelope(String voteId,
                        String electionId,
                        byte[] iv,
                        byte[] ciphertext,
                        byte[] encryptedSymmetricKey,
                        byte[] signature) {
        this.voteId = voteId;
        this.electionId = electionId;
        this.iv = Arrays.copyOf(iv, iv.length);
        this.ciphertext = Arrays.copyOf(ciphertext, ciphertext.length);
        this.encryptedSymmetricKey = Arrays.copyOf(encryptedSymmetricKey, encryptedSymmetricKey.length);
        this.signature = Arrays.copyOf(signature, signature.length);
    }

    public String getVoteId() { return voteId; }
    public String getElectionId() { return electionId; }
    public byte[] getIv() { return Arrays.copyOf(iv, iv.length); }
    public byte[] getCiphertext() { return Arrays.copyOf(ciphertext, ciphertext.length); }
    public byte[] getEncryptedSymmetricKey() { return Arrays.copyOf(encryptedSymmetricKey, encryptedSymmetricKey.length); }
    public byte[] getSignature() { return Arrays.copyOf(signature, signature.length); }
}
