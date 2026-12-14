package evote.service;

import evote.crypto.*;
import evote.model.AuthSession;
import evote.model.Role;
import evote.model.UserAccount;
import evote.storage.DataPaths;
import evote.storage.Repository;

import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.UUID;

public class AuthService {
    private final Repository repository;
    private final CAService caService;

    public AuthService(Repository repository, CAService caService) {
        this.repository = repository;
        this.caService = caService;
    }

    public UserAccount registerVoter(String firstName,
                                     String lastName,
                                     String username,
                                     char[] password) throws Exception {
        requireUniqueLogin(username);
        String id = UUID.randomUUID().toString();
        String displayName = firstName + " " + lastName;
        return createAccount(id, Role.VOTER, username, displayName,
                null, null, firstName, lastName, password);
    }

    public UserAccount registerOrganizer(String organizationName,
                                         String identificationNumber,
                                         char[] password) throws Exception {
        // identifikacioni broj sluzi kao korisnicko ime organizatora
        requireUniqueLogin(identificationNumber);
        String id = UUID.randomUUID().toString();
        return createAccount(id, Role.ORGANIZER, identificationNumber, organizationName,
                organizationName, identificationNumber, null, null, password);
    }

    private UserAccount createAccount(String id,
                                      Role role,
                                      String loginName,
                                      String displayName,
                                      String organizationName, //ime prezime ili orgName
                                      String identificationNumber, //org ima klijent nema
                                      String firstName,
                                      String lastName,
                                      char[] password) throws Exception {
        byte[] salt = PasswordHasher.newSalt();
        byte[] hash = PasswordHasher.hash(password, salt);
        KeyPair keyPair = CryptoUtils.generateRsaKeyPair(2048);
        X509Certificate certificate = caService.issueUserCertificate(
                role, displayName, loginName, identificationNumber, keyPair.getPublic());

        String baseName = safe(loginName) + "-" + id.substring(0, 8);
        Path certPath = DataPaths.CERTIFICATES.resolve(baseName + ".crt.pem");
        Path keyPath = DataPaths.PRIVATE_KEYS.resolve(baseName + ".key.enc");
        CertificateUtils.writePem(certificate, certPath);
        UserKeyStore.savePrivateKey(keyPair.getPrivate(), password, keyPath);

        UserAccount account = new UserAccount(
                id, role, loginName, displayName,
                organizationName, identificationNumber, firstName, lastName,
                salt, hash,
                certPath.toString(), keyPath.toString(), CertificateUtils.fingerprint(certificate));
        repository.state().getUsers().put(id, account);
        repository.save();
        return account;
    }

    public UserAccount validateCertificateAndResolve(Path certificatePath) throws Exception {
        X509Certificate certificate = CertificateUtils.readCertificate(certificatePath);
        String fingerprint = CertificateUtils.fingerprint(certificate);
        UserAccount user = repository.state().getUsers().values().stream()
                .filter(u -> u.getCertificateFingerprint().equalsIgnoreCase(fingerprint))
                .findFirst()
                .orElseThrow(() -> new SecurityException("Sertifikat ne pripada registrovanom korisniku."));

        if (user.isRevoked()) {
            throw new SecurityException("Nalog/sertifikat je povučen.");
        }
        caService.validateUserCertificate(certificate, user.getRole());
        return user;
    }

    public AuthSession completeLogin(UserAccount certificateUser,
                                     String enteredLogin,
                                     char[] password) throws Exception {
        boolean loginMatches = certificateUser.getLoginName().equals(enteredLogin);
        boolean passwordMatches = PasswordHasher.verify(
                password, certificateUser.getPasswordSalt(), certificateUser.getPasswordHash());

        if (!loginMatches || !passwordMatches) {
            certificateUser.incrementFailedLoginAttempts();
            if (certificateUser.getFailedLoginAttempts() >= 3 && !certificateUser.isRevoked()) {
                X509Certificate cert = CertificateUtils.readCertificate(Path.of(certificateUser.getCertificatePath()));
                caService.revokeUserCertificate(certificateUser.getRole(), cert);
                certificateUser.markRevoked();
            }
            repository.save();
            throw new SecurityException(certificateUser.isRevoked()
                    ? "Tri neuspješne prijave. Sertifikat je automatski povučen."
                    : "Pogrešno korisničko ime/identifikacioni broj ili lozinka. Pokušaj: "
                    + certificateUser.getFailedLoginAttempts() + "/3");
        }

        certificateUser.resetFailedLoginAttempts();
        repository.save();
        return new AuthSession(certificateUser, password);
    }

    private void requireUniqueLogin(String login) {
        boolean exists = repository.state().getUsers().values().stream()
                .anyMatch(u -> u.getLoginName().equalsIgnoreCase(login));
        if (exists) throw new IllegalArgumentException("Korisničko ime/identifikacioni broj već postoji.");
    }

    private static String safe(String value) {
        return value.replaceAll("[^a-zA-Z0-9._-]", "_");
    }
}
