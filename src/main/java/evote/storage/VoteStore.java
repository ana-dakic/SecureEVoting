package evote.storage;

import evote.model.VoteEnvelope;
import evote.model.VoteMetadata;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class VoteStore {

    public void saveVote(VoteEnvelope vote, VoteMetadata metadata) throws IOException {
        Path voteDir = DataPaths.VOTES.resolve(vote.getElectionId());
        Path metaDir = DataPaths.METADATA.resolve(vote.getElectionId());
        Files.createDirectories(voteDir);
        Files.createDirectories(metaDir);

        writeObject(voteDir.resolve(vote.getVoteId() + ".vote"), vote);
        writeObject(metaDir.resolve(metadata.getVoteId() + ".meta"), metadata);
    }

    public List<VoteEnvelope> loadVotes(String electionId) throws IOException {
        Path dir = DataPaths.VOTES.resolve(electionId);
        if (!Files.exists(dir)) return List.of();
        List<VoteEnvelope> result = new ArrayList<>();
        try (var stream = Files.list(dir)) {
            for (Path path : stream.filter(p -> p.getFileName().toString().endsWith(".vote")).toList()) {
                result.add(readObject(path, VoteEnvelope.class));
            }
        }
        return result;
    }

    public VoteEnvelope loadVote(String electionId, String voteId) throws IOException {
        return readObject(DataPaths.VOTES.resolve(electionId).resolve(voteId + ".vote"), VoteEnvelope.class);
    }

    public VoteMetadata loadMetadata(String electionId, String voteId) throws IOException {
        return readObject(DataPaths.METADATA.resolve(electionId).resolve(voteId + ".meta"), VoteMetadata.class);
    }

    public List<VoteMetadata> loadMetadataForElection(String electionId) throws IOException {
        Path dir = DataPaths.METADATA.resolve(electionId);
        if (!Files.exists(dir)) return List.of();
        List<VoteMetadata> result = new ArrayList<>();
        try (var stream = Files.list(dir)) {
            for (Path path : stream.filter(p -> p.getFileName().toString().endsWith(".meta")).toList()) {
                result.add(readObject(path, VoteMetadata.class));
            }
        }
        return result;
    }

    private static void writeObject(Path path, Object object) throws IOException {
        try (ObjectOutputStream out = new ObjectOutputStream(Files.newOutputStream(path))) {
            out.writeObject(object);
        }
    }

    private static <T> T readObject(Path path, Class<T> type) throws IOException {
        try (ObjectInputStream in = new ObjectInputStream(Files.newInputStream(path))) {
            return type.cast(in.readObject());
        } catch (ClassNotFoundException e) {
            throw new IOException("Ne mogu učitati datoteku " + path, e);
        }
    }
}
