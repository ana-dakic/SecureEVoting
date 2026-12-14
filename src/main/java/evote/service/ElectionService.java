package evote.service;

import evote.model.Election;
import evote.model.Role;
import evote.model.UserAccount;
import evote.storage.Repository;

import java.util.Comparator;
import java.util.List;
import java.util.UUID;

public class ElectionService {
    private final Repository repository;

    public ElectionService(Repository repository) {
        this.repository = repository;
    }

    public Election createElection(UserAccount organizer,
                                   String title,
                                   String description,
                                   long startMillis,
                                   long endMillis,
                                   List<String> options) throws Exception {
        if (organizer.getRole() != Role.ORGANIZER) {
            throw new SecurityException("Samo organizator može kreirati glasanje.");
        }
        if (title == null || title.isBlank()) throw new IllegalArgumentException("Naslov je obavezan.");
        if (endMillis <= startMillis) throw new IllegalArgumentException("Kraj mora biti poslije početka.");
        if (options.size() < 2 || options.size() > 5) {
            throw new IllegalArgumentException("Glasanje mora imati 2-5 opcija.");
        }
        if (options.stream().anyMatch(String::isBlank) || options.stream().distinct().count() != options.size()) {
            throw new IllegalArgumentException("Opcije moraju biti neprazne i različite.");
        }

        Election election = new Election(UUID.randomUUID().toString(), organizer.getId(),
                title.trim(), description == null ? "" : description.trim(), startMillis, endMillis, options);
        repository.state().getElections().put(election.getId(), election);
        repository.save();
        return election;
    }

    public List<Election> activeElections() {
        return repository.state().getElections().values().stream()
                .filter(e -> e.getStatus() == Election.Status.ACTIVE)
                .sorted(Comparator.comparingLong(Election::getStartEpochMillis))
                .toList();
    }

    public List<Election> electionsForOrganizer(String organizerId) {
        return repository.state().getElections().values().stream()
                .filter(e -> e.getOrganizerUserId().equals(organizerId))
                .sorted(Comparator.comparingLong(Election::getCreatedAtEpochMillis).reversed())
                .toList();
    }

    public Election requireElection(String electionId) {
        Election election = repository.state().getElections().get(electionId);
        if (election == null) throw new IllegalArgumentException("Glasanje ne postoji.");
        return election;
    }
}
