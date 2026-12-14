package evote.app;

import evote.crypto.CAService;
import evote.model.*;
import evote.service.AuthService;
import evote.service.ElectionService;
import evote.service.VotingService;
import evote.storage.*;

import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.*;

public class ConsoleApp {
    private static final DateTimeFormatter DATE_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");
    private final Scanner scanner = new Scanner(System.in);

    private Repository repository;
    private AuthService authService;
    private ElectionService electionService;
    private VotingService votingService;

    public void run() throws Exception {
        //pravi potrebne foldere
        DataPaths.ensureAll();
        char[] masterPassword = initializeServices();
        Arrays.fill(masterPassword, '\0');

        System.out.println("\n=== ETF SECURE E-VOTING ===");
        while (true) {
            System.out.println("\n1. Registracija");
            System.out.println("2. Prijava");
            System.out.println("0. Izlaz");
            switch (read("Izbor: ")) {
                case "1" -> register();
                case "2" -> login();
                case "0" -> {
                    System.out.println("Doviđenja.");
                    return;
                }
                default -> System.out.println("Nepoznata opcija.");
            }
        }
    }

    private char[] initializeServices() throws Exception {
        //ucitavanje postojecih podataka
        repository = new Repository();
        boolean existing = java.nio.file.Files.exists(DataPaths.CA.resolve("root-ca.p12"));
        //unos master lozinke
        char[] masterPassword;
        if (!existing) {
            System.out.println("Prvo pokretanje: kreira se CA hijerarhija u dva nivoa.");
            while (true) {
                char[] p1 = readPassword("Postavite master lozinku CA okruženja: ");
                char[] p2 = readPassword("Ponovite master lozinku: ");
                if (p1.length >= 8 && Arrays.equals(p1, p2)) {
                    masterPassword = p1;
                    Arrays.fill(p2, '\0');
                    break;
                }
                Arrays.fill(p1, '\0');
                Arrays.fill(p2, '\0');
                System.out.println("Lozinke moraju biti iste i imati najmanje 8 znakova.");
            }
        } else {
            masterPassword = readPassword("Master lozinka CA okruženja: ");
        }

        //kreiranje ili ucitavanje ca hijerarhije
        CAService caService;
        try {
            caService = new CAService(masterPassword);
        } catch (Exception ex) {
            Arrays.fill(masterPassword, '\0');
            throw new IllegalStateException("Ne mogu otvoriti CA okruženje. Provjerite master lozinku.", ex);
        }
        //ucitavanje hmac kljuca
        byte[] hmacKey = new SystemSecretStore().loadOrCreate(masterPassword);
        authService = new AuthService(repository, caService);
        electionService = new ElectionService(repository);
        votingService = new VotingService(repository, new VoteStore(), electionService, hmacKey);
        Arrays.fill(hmacKey, (byte) 0);
        return masterPassword;
    }

    private void register() {
        try {
            System.out.println("\n1. Organizator");
            System.out.println("2. Glasač");
            String type = read("Tip naloga: ");
            if (type.equals("1")) {
                String organization = requireText("Naziv organizacije: ");
                String identification = requireText("Identifikacioni broj: ");
                char[] password = readNewPassword();
                try {
                    UserAccount user = authService.registerOrganizer(organization, identification, password);
                    printRegistrationResult(user);
                } finally {
                    Arrays.fill(password, '\0');
                }
            } else if (type.equals("2")) {
                String firstName = requireText("Ime: ");
                String lastName = requireText("Prezime: ");
                String username = requireText("Korisničko ime: ");
                char[] password = readNewPassword();
                try {
                    UserAccount user = authService.registerVoter(firstName, lastName, username, password);
                    printRegistrationResult(user);
                } finally {
                    Arrays.fill(password, '\0');
                }
            } else {
                System.out.println("Nepoznat tip naloga.");
            }
        } catch (Exception ex) {
            error(ex);
        }
    }

    private void printRegistrationResult(UserAccount user) {
        System.out.println("\nRegistracija uspješna.");
        System.out.println("Login: " + user.getLoginName());
        System.out.println("Digitalni sertifikat: " + user.getCertificatePath());
        System.out.println("Zaštićeni privatni ključ: " + user.getEncryptedPrivateKeyPath());
        System.out.println("Sačuvajte putanju sertifikata!");
    }

    private void login() {
        try {
            System.out.println("\n Korak 1/2: digitalni sertifikat ");
            Path certPath = Path.of(requireText("Putanja do sertifikata: "));
            UserAccount certificateUser = authService.validateCertificateAndResolve(certPath);
            System.out.println("Sertifikat je validan. Prepoznat nalog tipa: " + certificateUser.getRole());

            System.out.println("\n Korak 2/2: ");
            String login = requireText(certificateUser.getRole() == Role.ORGANIZER
                    ? "Identifikacioni broj: " : "Korisničko ime: ");
            char[] password = readPassword("Lozinka: ");
            try (AuthSession session = authService.completeLogin(certificateUser, login, password)) {
                Arrays.fill(password, '\0');
                System.out.println("Prijava uspješna. Dobrodošli, " + session.getUser().getDisplayName() + ".");
                if (session.getUser().getRole() == Role.ORGANIZER) organizerMenu(session);
                else voterMenu(session);
            } finally {
                Arrays.fill(password, '\0');
            }
        } catch (Exception ex) {
            error(ex);
        }
    }

    private void organizerMenu(AuthSession session) {
        while (true) {
            System.out.println("\n=== ORGANIZATOR ===");
            System.out.println("1. Kreiraj glasanje");
            System.out.println("2. Prikaži moja glasanja i statuse");
            System.out.println("3. Pokreni brojanje i preuzmi rezultate");
            System.out.println("4. Verifikuj digitalni potpis izvještaja");
            System.out.println("0. Odjava");
            try {
                switch (read("Izbor: ")) {
                    case "1" -> createElection(session.getUser());
                    case "2" -> listOrganizerElections(session.getUser());
                    case "3" -> countElection(session);
                    case "4" -> verifyReport(session.getUser());
                    case "0" -> { return; }
                    default -> System.out.println("Nepoznata opcija.");
                }
            } catch (Exception ex) {
                error(ex);
            }
        }
    }

    private void voterMenu(AuthSession session) {
        while (true) {
            System.out.println("\n=== GLASAČ ===");
            System.out.println("1. Aktivna glasanja");
            System.out.println("2. Glasaj");
            System.out.println("3. Verifikuj potvrdu glasa (bez otkrivanja sadržaja)");
            System.out.println("0. Odjava");
            try {
                switch (read("Izbor: ")) {
                    case "1" -> listActiveElections();
                    case "2" -> castVote(session);
                    case "3" -> verifyReceipt();
                    case "0" -> { return; }
                    default -> System.out.println("Nepoznata opcija.");
                }
            } catch (Exception ex) {
                error(ex);
            }
        }
    }

    private void createElection(UserAccount organizer) throws Exception {
        String title = requireText("Naslov: ");
        String description = read("Opis: ");
        long start = readDateTime("Početak (yyyy-MM-dd HH:mm): ");
        long end = readDateTime("Kraj (yyyy-MM-dd HH:mm): ");
        int count = readInt("Broj opcija (2-5): ", 2, 5);
        List<String> options = new ArrayList<>();
        for (int i = 1; i <= count; i++) {
            options.add(requireText("Opcija " + i + ": "));
        }
        Election election = electionService.createElection(
                organizer, title, description, start, end, options);
        System.out.println("Glasanje kreirano. ID: " + election.getId());
    }

    private void listOrganizerElections(UserAccount organizer) {
        List<Election> elections = electionService.electionsForOrganizer(organizer.getId());
        if (elections.isEmpty()) {
            System.out.println("Nema kreiranih glasanja.");
            return;
        }
        elections.forEach(this::printElection);
    }

    private void listActiveElections() {
        List<Election> elections = electionService.activeElections();
        if (elections.isEmpty()) {
            System.out.println("Trenutno nema aktivnih glasanja.");
            return;
        }
        elections.forEach(this::printElection);
    }

    private void printElection(Election election) {
        System.out.println("\nID: " + election.getId());
        System.out.println("Naslov: " + election.getTitle());
        System.out.println("Status: " + election.getStatus());
        System.out.println("Period: " + formatTime(election.getStartEpochMillis())
                + " -> " + formatTime(election.getEndEpochMillis()));
        System.out.println("Opcije: " + String.join(" | ", election.getOptions()));
        if (election.isCounted()) {
            System.out.println("Izvještaj: " + election.getResultReportPath());
            System.out.println("Potpis: " + election.getResultSignaturePath());
        }
    }

    private void castVote(AuthSession session) throws Exception {
        List<Election> active = electionService.activeElections();
        if (active.isEmpty()) {
            System.out.println("Nema aktivnih glasanja.");
            return;
        }
        active.forEach(this::printElection);
        String id = requireText("ID glasanja: ");
        Election election = electionService.requireElection(id);
        for (int i = 0; i < election.getOptions().size(); i++) {
            System.out.println((i + 1) + ". " + election.getOptions().get(i));
        }
        int option = readInt("Odaberite opciju: ", 1, election.getOptions().size()) - 1;
        String receipt = votingService.castVote(session, id, option);
        System.out.println("Glas je uspješno upisan.");
        System.out.println("POTVRDA: " + receipt);
        System.out.println("Ova vrijednost omogućava provjeru evidentiranja vaseg glasa.");
    }

    private void verifyReceipt() throws Exception {
        String electionId = requireText("ID glasanja: ");
        String receipt = requireText("Potvrda: ");
        boolean valid = votingService.verifyReceipt(electionId, receipt);
        System.out.println(valid
                ? "Potvrda je validna: glas je evidentiran, a metapodaci nisu izmijenjeni."
                : "Potvrda nije pronađena ili integritet metapodataka nije ispravan.");
    }

    private void countElection(AuthSession session) throws Exception {
        listOrganizerElections(session.getUser());
        String id = requireText("ID završenog glasanja: ");
        Election election = votingService.countAndExport(session, id);
        System.out.println("Rezultati su spremni.");
        System.out.println("Izvještaj: " + election.getResultReportPath());
        System.out.println("Digitalni potpis: " + election.getResultSignaturePath());
        System.out.println("\n--- REZULTATI GLASANJA ---");
        System.out.println(java.nio.file.Files.readString(Path.of(election.getResultReportPath())));
    }

    private void verifyReport(UserAccount organizer) throws Exception {
        List<Election> counted = electionService.electionsForOrganizer(organizer.getId()).stream()
                .filter(Election::isCounted).toList();
        if (counted.isEmpty()) {
            System.out.println("Nema izbrojanih glasanja.");
            return;
        }
        counted.forEach(this::printElection);
        Election election = electionService.requireElection(requireText("ID glasanja: "));
        if (!election.getOrganizerUserId().equals(organizer.getId())) {
            throw new SecurityException("Glasanje ne pripada prijavljenom organizatoru.");
        }
        System.out.println(votingService.verifyExportedReport(election)
                ? "Digitalni potpis izvještaja je ispravan."
                : "Digitalni potpis izvještaja nije ispravan.");
    }

    private char[] readNewPassword() {
        while (true) {
            char[] p1 = readPassword("Lozinka (min. 8 znakova): ");
            char[] p2 = readPassword("Ponovite lozinku: ");
            if (p1.length >= 8 && Arrays.equals(p1, p2)) {
                Arrays.fill(p2, '\0');
                return p1;
            }
            Arrays.fill(p1, '\0');
            Arrays.fill(p2, '\0');
            System.out.println("Lozinke nisu iste ili su prekratke.");
        }
    }

    private String read(String prompt) {
        System.out.print(prompt);
        return scanner.nextLine().trim();
    }

    private char[] readPassword(String prompt) {
        return read(prompt).toCharArray();
    }

    private String requireText(String prompt) {
        while (true) {
            String value = read(prompt);
            if (!value.isBlank()) return value;
            System.out.println("Vrijednost je obavezna.");
        }
    }

    private int readInt(String prompt, int min, int max) {
        while (true) {
            try {
                int value = Integer.parseInt(read(prompt));
                if (value >= min && value <= max) return value;
            } catch (NumberFormatException ignored) {}
            System.out.println("Unesite broj od " + min + " do " + max + ".");
        }
    }

    private long readDateTime(String prompt) {
        while (true) {
            try {
                LocalDateTime value = LocalDateTime.parse(read(prompt), DATE_TIME);
                return value.atZone(ZoneId.systemDefault()).toInstant().toEpochMilli();
            } catch (DateTimeParseException ex) {
                System.out.println("Format mora biti npr. 2026-09-20 18:30.");
            }
        }
    }

    private String formatTime(long millis) {
        return LocalDateTime.ofInstant(java.time.Instant.ofEpochMilli(millis), ZoneId.systemDefault())
                .format(DATE_TIME);
    }

    private void error(Exception ex) {
        System.out.println("GREŠKA: " + (ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage()));
    }
}
