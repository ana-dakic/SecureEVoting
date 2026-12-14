package evote.service;

import evote.crypto.CertificateUtils;
import evote.crypto.CryptoUtils;
import evote.crypto.UserKeyStore;
import evote.model.*;
import evote.storage.DataPaths;
import evote.storage.Repository;
import evote.storage.VoteStore;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;

public class VotingService {
    private final Repository repository;
    private final VoteStore voteStore;
    private final ElectionService electionService;
    private final byte[] metadataHmacKey;

    public VotingService(Repository repository,
                         VoteStore voteStore,
                         ElectionService electionService,
                         byte[] metadataHmacKey) {
        this.repository = repository;
        this.voteStore = voteStore;
        this.electionService = electionService;
        this.metadataHmacKey = Arrays.copyOf(metadataHmacKey, metadataHmacKey.length);
    }

    public String castVote(AuthSession session, String electionId, int optionIndex) throws Exception {
        UserAccount voter = session.getUser();
        if (voter.getRole() != Role.VOTER) throw new SecurityException("Samo glasač može glasati.");

        Election election = electionService.requireElection(electionId);
        if (election.getStatus() != Election.Status.ACTIVE) {
            throw new IllegalStateException("Glasanje trenutno nije aktivno.");
        }
        if (optionIndex < 0 || optionIndex >= election.getOptions().size()) {
            throw new IllegalArgumentException("Neispravna opcija.");
        }

        String voterTag = voterTag(voter.getId(), electionId);
        for (VoteMetadata metadata : voteStore.loadMetadataForElection(electionId)) {
            if (!metadata.getElectionId().equals(electionId) || !verifyMetadata(metadata)) {
                throw new SecurityException("Integritet postojećih metapodataka glasanja nije ispravan.");
            }
            if (metadata.getVoterTag().equals(voterTag)) {
                throw new IllegalStateException("Već ste glasali na ovom glasanju.");
            }
        }

        UserAccount organizer = repository.state().getUsers().get(election.getOrganizerUserId());
        if (organizer == null) throw new IllegalStateException("Organizator glasanja ne postoji.");
        X509Certificate organizerCert = CertificateUtils.readCertificate(Path.of(organizer.getCertificatePath()));

        String voteId = UUID.randomUUID().toString();
        SecretKey aesKey = CryptoUtils.generateAesKey();
        String selectedOption = election.getOptions().get(optionIndex);
        CryptoUtils.AesCiphertext encryptedVote = CryptoUtils.aesEncrypt(
                selectedOption.getBytes(StandardCharsets.UTF_8), aesKey);
        byte[] encryptedAesKey = CryptoUtils.rsaEncrypt(aesKey.getEncoded(), organizerCert.getPublicKey());

        char[] password = session.passwordCopy();
        PrivateKey voterPrivateKey;
        try {
            voterPrivateKey = UserKeyStore.loadPrivateKey(voter, password);
        } finally {
            Arrays.fill(password, '\0');
        }

        byte[] payload = CryptoUtils.votePayload(
                electionId, voteId, encryptedVote.iv(), encryptedVote.ciphertext(), encryptedAesKey);
        byte[] signature = CryptoUtils.sign(payload, voterPrivateKey);
        String receipt = CryptoUtils.sha256Hex(CryptoUtils.concat(payload, signature));

        long timestamp = System.currentTimeMillis();
        byte[] metadataPayload = CryptoUtils.metadataPayload(
                voteId, electionId, voterTag, voter.getCertificateFingerprint(), timestamp, receipt);
        byte[] metadataMac = CryptoUtils.hmac(metadataHmacKey, metadataPayload);

        VoteEnvelope envelope = new VoteEnvelope(
                voteId, electionId, encryptedVote.iv(), encryptedVote.ciphertext(), encryptedAesKey, signature);
        VoteMetadata metadata = new VoteMetadata(
                voteId, electionId, voterTag, voter.getCertificateFingerprint(), timestamp, receipt, metadataMac);
        voteStore.saveVote(envelope, metadata);
        return receipt;
    }

    public boolean verifyReceipt(String electionId, String receipt) throws Exception {
        for (VoteMetadata metadata : voteStore.loadMetadataForElection(electionId)) {
            if (!metadata.getReceipt().equalsIgnoreCase(receipt)) continue;
            try {
                VoteEnvelope vote = voteStore.loadVote(electionId, metadata.getVoteId());
                verifyStoredVote(electionId, vote, metadata);
                return true;
            } catch (Exception ex) {
                return false;
            }
        }
        return false;
    }

    public Election countAndExport(AuthSession organizerSession, String electionId) throws Exception {
        UserAccount organizer = organizerSession.getUser();
        if (organizer.getRole() != Role.ORGANIZER) {
            throw new SecurityException("Samo organizator može brojati glasove.");
        }
        Election election = electionService.requireElection(electionId);
        if (!election.getOrganizerUserId().equals(organizer.getId())) {
            throw new SecurityException("Ovo glasanje ne pripada prijavljenom organizatoru.");
        }
        if (election.getStatus() == Election.Status.ACTIVE || election.getStatus() == Election.Status.UPCOMING) {
            throw new IllegalStateException("Glasovi se mogu brojati tek nakon završetka glasanja.");
        }
        if (election.isCounted()) return election;

        char[] password = organizerSession.passwordCopy();
        PrivateKey organizerPrivateKey;
        try {
            organizerPrivateKey = UserKeyStore.loadPrivateKey(organizer, password);
        } finally {
            Arrays.fill(password, '\0');
        }

        Map<String, Integer> counts = new LinkedHashMap<>();
        election.getOptions().forEach(option -> counts.put(option, 0));
        Set<String> processedVoteIds = new HashSet<>();
        int invalidVotes = 0;

        for (VoteEnvelope vote : voteStore.loadVotes(electionId)) {
            try {
                if (!processedVoteIds.add(vote.getVoteId())) {
                    throw new SecurityException("Dupliran identifikator glasa.");
                }
                VoteMetadata metadata = voteStore.loadMetadata(electionId, vote.getVoteId());
                verifyStoredVote(electionId, vote, metadata);

                byte[] aesBytes = CryptoUtils.rsaDecrypt(vote.getEncryptedSymmetricKey(), organizerPrivateKey);
                SecretKey aesKey = new SecretKeySpec(aesBytes, "AES");
                byte[] plaintext = CryptoUtils.aesDecrypt(vote.getCiphertext(), vote.getIv(), aesKey);
                String option = new String(plaintext, StandardCharsets.UTF_8);
                if (!counts.containsKey(option)) throw new SecurityException("Glas sadrži nepoznatu opciju.");
                counts.computeIfPresent(option, (k, value) -> value + 1);
            } catch (Exception ex) {
                invalidVotes++;
            }
        }

        String report = buildReport(election, counts, invalidVotes);
        String safeTitle = election.getTitle().replaceAll("[^a-zA-Z0-9._-]", "_");
        String prefix = safeTitle + "-" + election.getId().substring(0, 8);
        Path reportPath = DataPaths.EXPORTS.resolve(prefix + "-results.txt");
        Path signaturePath = DataPaths.EXPORTS.resolve(prefix + "-results.sig");
        Files.writeString(reportPath, report, StandardCharsets.UTF_8);
        Files.write(signaturePath, CryptoUtils.sign(report.getBytes(StandardCharsets.UTF_8), organizerPrivateKey));

        election.markCounted(reportPath.toString(), signaturePath.toString());
        repository.save();
        return election;
    }

    public boolean verifyExportedReport(Election election) throws Exception {
        if (!election.isCounted()) return false;
        UserAccount organizer = repository.state().getUsers().get(election.getOrganizerUserId());
        X509Certificate cert = CertificateUtils.readCertificate(Path.of(organizer.getCertificatePath()));
        byte[] report = Files.readAllBytes(Path.of(election.getResultReportPath()));
        byte[] signature = Files.readAllBytes(Path.of(election.getResultSignaturePath()));
        return CryptoUtils.verify(report, signature, cert.getPublicKey());
    }

    private void verifyStoredVote(String expectedElectionId,
                                  VoteEnvelope vote,
                                  VoteMetadata metadata) throws Exception {
        if (!verifyMetadata(metadata)) {
            throw new SecurityException("Neispravan HMAC metapodataka.");
        }
        if (!expectedElectionId.equals(vote.getElectionId())
                || !expectedElectionId.equals(metadata.getElectionId())
                || !vote.getVoteId().equals(metadata.getVoteId())) {
            throw new SecurityException("Glas i metapodaci ne pripadaju istom glasanju.");
        }

        byte[] payload = CryptoUtils.votePayload(
                vote.getElectionId(), vote.getVoteId(), vote.getIv(), vote.getCiphertext(),
                vote.getEncryptedSymmetricKey());
        String calculatedReceipt = CryptoUtils.sha256Hex(CryptoUtils.concat(payload, vote.getSignature()));
        if (!calculatedReceipt.equalsIgnoreCase(metadata.getReceipt())) {
            throw new SecurityException("Potvrda se ne poklapa sa sačuvanim glasom.");
        }

        UserAccount voter = repository.state().getUsers().values().stream()
                .filter(u -> u.getRole() == Role.VOTER)
                .filter(u -> u.getCertificateFingerprint().equalsIgnoreCase(metadata.getCertificateFingerprint()))
                .findFirst()
                .orElseThrow(() -> new SecurityException("Nepoznat potpisnik glasa."));
        X509Certificate voterCert = CertificateUtils.readCertificate(Path.of(voter.getCertificatePath()));
        if (!CertificateUtils.fingerprint(voterCert).equalsIgnoreCase(metadata.getCertificateFingerprint())) {
            throw new SecurityException("Sertifikat potpisnika se ne poklapa sa metapodacima.");
        }
        if (!CryptoUtils.verify(payload, vote.getSignature(), voterCert.getPublicKey())) {
            throw new SecurityException("Digitalni potpis glasa nije ispravan.");
        }
    }

    private boolean verifyMetadata(VoteMetadata metadata) throws Exception {
        byte[] payload = CryptoUtils.metadataPayload(
                metadata.getVoteId(), metadata.getElectionId(), metadata.getVoterTag(),
                metadata.getCertificateFingerprint(), metadata.getTimestampEpochMillis(), metadata.getReceipt());
        byte[] recalculatedHmac = CryptoUtils.hmac(metadataHmacKey, payload);
        return MessageDigest.isEqual(recalculatedHmac, metadata.getHmac());
    }

    private String voterTag(String voterId, String electionId) throws Exception {
        byte[] input = ("voter:" + voterId + "|election:" + electionId).getBytes(StandardCharsets.UTF_8);
        return CryptoUtils.hex(CryptoUtils.hmac(metadataHmacKey, input));
    }

    private String buildReport(Election election, Map<String, Integer> counts, int invalidVotes) {
        StringBuilder out = new StringBuilder();
        out.append("IZVJESTAJ O GLASANJU\n")
                .append("======================================\n")
                .append("ID: ").append(election.getId()).append('\n')
                .append("Naslov: ").append(election.getTitle()).append('\n')
                .append("Opis: ").append(election.getDescription()).append('\n')
                .append("Pocetak: ").append(Instant.ofEpochMilli(election.getStartEpochMillis())).append('\n')
                .append("Kraj: ").append(Instant.ofEpochMilli(election.getEndEpochMillis())).append('\n')
                .append("Brojanje: ").append(Instant.now()).append("\n\n")
                .append("Rezultati:\n");
        int valid = 0;
        for (var entry : counts.entrySet()) {
            out.append("- ").append(entry.getKey()).append(": ").append(entry.getValue()).append('\n');
            valid += entry.getValue();
        }
        out.append("\nValidni glasovi: ").append(valid)
                .append("\nOdbaceni/neispravni glasovi: ").append(invalidVotes)
                .append('\n');
        return out.toString();
    }
}
