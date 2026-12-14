package evote.crypto;

import evote.model.Role;
import evote.storage.DataPaths;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

public class CAService {
    private static final String PROVIDER = "BC";
    private static final String ROOT_ALIAS = "root-ca";
    private static final String ORGANIZER_ALIAS = "organizer-ca";
    private static final String VOTER_ALIAS = "voter-ca";

    private static final Path ROOT_STORE = DataPaths.CA.resolve("root-ca.p12");
    private static final Path ORGANIZER_STORE = DataPaths.CA.resolve("organizer-ca.p12");
    private static final Path VOTER_STORE = DataPaths.CA.resolve("voter-ca.p12");

    private static final Path ROOT_CRL = DataPaths.CRL.resolve("root-ca.crl.pem");
    private static final Path ORGANIZER_CRL = DataPaths.CRL.resolve("organizer-ca.crl.pem");
    private static final Path VOTER_CRL = DataPaths.CRL.resolve("voter-ca.crl.pem");

    private static final Path ROOT_REVOCATIONS = DataPaths.CA.resolve("root-revocations.ser");
    private static final Path ORGANIZER_REVOCATIONS = DataPaths.CA.resolve("organizer-revocations.ser");
    private static final Path VOTER_REVOCATIONS = DataPaths.CA.resolve("voter-revocations.ser");

    private final char[] masterPassword;
    private CAIdentity root;
    private CAIdentity organizerCa;
    private CAIdentity voterCa;

    public CAService(char[] masterPassword) throws Exception {
        this.masterPassword = Arrays.copyOf(masterPassword, masterPassword.length);
        if (Files.exists(ROOT_STORE)) { // da li postoji root ca
            loadExisting();
        } else {
            initializeHierarchy();
        }
        ensureCrlsExist();
    }

    private void initializeHierarchy() throws Exception {
        KeyPair rootKeys = CryptoUtils.generateRsaKeyPair(3072);
        X500Name rootSubject = new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.CN, "ETF Secure Vote Root CA")
                .addRDN(BCStyle.O, "Elektrotehnicki fakultet Banja Luka")
                .addRDN(BCStyle.OU, "Root CA")
                .build();
        X509Certificate rootCert = createRootCertificate(rootSubject, rootKeys);
        root = new CAIdentity(ROOT_ALIAS, rootKeys.getPrivate(), rootCert);

        KeyPair organizerKeys = CryptoUtils.generateRsaKeyPair(3072);
        X500Name organizerSubject = new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.CN, "ETF Secure Vote Organizational CA")
                .addRDN(BCStyle.O, "Elektrotehnicki fakultet Banja Luka")
                .addRDN(BCStyle.OU, "ORGANIZER CA")
                .build();
        X509Certificate organizerCert = createSubCaCertificate(
                organizerSubject, organizerKeys.getPublic(), rootCert, rootKeys.getPrivate());
        organizerCa = new CAIdentity(ORGANIZER_ALIAS, organizerKeys.getPrivate(), organizerCert);

        KeyPair voterKeys = CryptoUtils.generateRsaKeyPair(3072);
        X500Name voterSubject = new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.CN, "ETF Secure Vote Voter CA")
                .addRDN(BCStyle.O, "Elektrotehnicki fakultet Banja Luka")
                .addRDN(BCStyle.OU, "VOTER CA")
                .build();
        X509Certificate voterCert = createSubCaCertificate(
                voterSubject, voterKeys.getPublic(), rootCert, rootKeys.getPrivate());
        voterCa = new CAIdentity(VOTER_ALIAS, voterKeys.getPrivate(), voterCert);

        saveIdentity(ROOT_STORE, ROOT_ALIAS, root.privateKey(), new X509Certificate[]{root.certificate()});
        saveIdentity(ORGANIZER_STORE, ORGANIZER_ALIAS, organizerCa.privateKey(),
                new X509Certificate[]{organizerCa.certificate(), root.certificate()});
        saveIdentity(VOTER_STORE, VOTER_ALIAS, voterCa.privateKey(),
                new X509Certificate[]{voterCa.certificate(), root.certificate()});

        CertificateUtils.writePem(root.certificate(), DataPaths.CA.resolve("root-ca.crt.pem"));
        CertificateUtils.writePem(organizerCa.certificate(), DataPaths.CA.resolve("organizer-ca.crt.pem"));
        CertificateUtils.writePem(voterCa.certificate(), DataPaths.CA.resolve("voter-ca.crt.pem"));

        saveRevocations(ROOT_REVOCATIONS, new LinkedHashMap<>());
        saveRevocations(ORGANIZER_REVOCATIONS, new LinkedHashMap<>());
        saveRevocations(VOTER_REVOCATIONS, new LinkedHashMap<>());
    }

    private void loadExisting() throws Exception {
        root = loadIdentity(ROOT_STORE, ROOT_ALIAS);
        organizerCa = loadIdentity(ORGANIZER_STORE, ORGANIZER_ALIAS);
        voterCa = loadIdentity(VOTER_STORE, VOTER_ALIAS);

        root.certificate().verify(root.certificate().getPublicKey());
        organizerCa.certificate().verify(root.certificate().getPublicKey());
        voterCa.certificate().verify(root.certificate().getPublicKey());
    }

    public X509Certificate issueUserCertificate(Role role,
                                                String displayName,
                                                String loginName,
                                                String identificationNumber,
                                                PublicKey publicKey) throws Exception {
        CAIdentity issuer = role == Role.ORGANIZER ? organizerCa : voterCa;
        X500NameBuilder subjectBuilder = new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.CN, displayName)
                .addRDN(BCStyle.O, "ETF Secure Vote")
                .addRDN(BCStyle.OU, role.name())
                .addRDN(BCStyle.UID, loginName);
            //za organizatora dodajemo i serijski broj
        if (identificationNumber != null && !identificationNumber.isBlank()) {
            subjectBuilder.addRDN(BCStyle.SERIALNUMBER, identificationNumber);
        }

        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                issuer.certificate(),
                randomSerial(), //serijski broj sertifikata
                Date.from(now.minus(Duration.ofMinutes(5))),
                Date.from(now.plus(Duration.ofDays(730))),
                subjectBuilder.build(),
                publicKey);

        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        //koriste priv kljuc za potpisivanje
        int keyUsage = KeyUsage.digitalSignature;
        if (role == Role.ORGANIZER) {
            //javni kljuc organizatora koristi se i za enkripciju AES kljuca
            keyUsage |= KeyUsage.keyEncipherment;
        }
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsage));
        builder.addExtension(Extension.extendedKeyUsage, false,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth));
        //id javnog kljuca korisnika
        builder.addExtension(Extension.subjectKeyIdentifier, false,
                ext.createSubjectKeyIdentifier(publicKey));
        //identifikator CA koji je izdao sertifikat
        builder.addExtension(Extension.authorityKeyIdentifier, false,
                ext.createAuthorityKeyIdentifier(issuer.certificate()));

        //CA pravi digitalni potpis sertifikata
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(PROVIDER)
                .build(issuer.privateKey());
        X509Certificate certificate = new JcaX509CertificateConverter()
                .setProvider(PROVIDER)
                .getCertificate(builder.build(signer));
        certificate.verify(issuer.certificate().getPublicKey());
        return certificate;
    }

    public void validateUserCertificate(X509Certificate certificate, Role expectedRole) throws Exception {
        //provjera vremenske validnosti
        certificate.checkValidity();
        root.certificate().checkValidity();
        CAIdentity issuer = expectedRole == Role.ORGANIZER ? organizerCa : voterCa;
        issuer.certificate().checkValidity();


        if (!certificate.getIssuerX500Principal().equals(issuer.certificate().getSubjectX500Principal())) {
            throw new GeneralSecurityException("Sertifikat nije izdao odgovarajući CA za ovu vrstu korisnika.");
        }
        certificate.verify(issuer.certificate().getPublicKey());
        issuer.certificate().verify(root.certificate().getPublicKey());
        root.certificate().verify(root.certificate().getPublicKey());

        X509CRL rootCrl = CertificateUtils.readCrl(ROOT_CRL);
        rootCrl.verify(root.certificate().getPublicKey());
        if (rootCrl.isRevoked(issuer.certificate())) {
            throw new GeneralSecurityException("Podređeni CA je povučen.");
        }

        X509CRL issuerCrl = CertificateUtils.readCrl(
                expectedRole == Role.ORGANIZER ? ORGANIZER_CRL : VOTER_CRL);
        issuerCrl.verify(issuer.certificate().getPublicKey());
        if (issuerCrl.isRevoked(certificate)) {
            throw new GeneralSecurityException("Korisnički sertifikat je povučen.");
        }

        if (certificate.getBasicConstraints() >= 0) {
            throw new GeneralSecurityException("Korisnički sertifikat ne smije biti CA sertifikat.");
        }
        boolean[] usage = certificate.getKeyUsage();
        if (usage == null || !usage[0]) {
            throw new GeneralSecurityException("Sertifikat nema dozvolu za digitalni potpis.");
        }
        if (expectedRole == Role.ORGANIZER && (usage.length <= 2 || !usage[2])) {
            throw new GeneralSecurityException("Organizatorski sertifikat nema keyEncipherment dozvolu.");
        }
        List<String> eku = certificate.getExtendedKeyUsage();
        if (eku == null || !eku.contains(KeyPurposeId.id_kp_clientAuth.getId())) {
            throw new GeneralSecurityException("Sertifikat nije namijenjen klijentskoj autentikaciji.");
        }
    }

    public void revokeUserCertificate(Role role, X509Certificate certificate) throws Exception {
        Path path = role == Role.ORGANIZER ? ORGANIZER_REVOCATIONS : VOTER_REVOCATIONS;
        Map<BigInteger, RevocationRecord> revocations = loadRevocations(path);
        revocations.putIfAbsent(certificate.getSerialNumber(),
                new RevocationRecord(new Date(), CRLReason.privilegeWithdrawn));
        saveRevocations(path, revocations);
        regenerateCrl(role == Role.ORGANIZER ? organizerCa : voterCa,
                revocations,
                role == Role.ORGANIZER ? ORGANIZER_CRL : VOTER_CRL);
    }

    private void ensureCrlsExist() throws Exception {
        if (!Files.exists(ROOT_CRL)) {
            regenerateCrl(root, loadRevocations(ROOT_REVOCATIONS), ROOT_CRL);
        }
        if (!Files.exists(ORGANIZER_CRL)) {
            regenerateCrl(organizerCa, loadRevocations(ORGANIZER_REVOCATIONS), ORGANIZER_CRL);
        }
        if (!Files.exists(VOTER_CRL)) {
            regenerateCrl(voterCa, loadRevocations(VOTER_REVOCATIONS), VOTER_CRL);
        }
    }

    private void regenerateCrl(CAIdentity issuer,
                               Map<BigInteger, RevocationRecord> revocations,
                               Path output) throws Exception {
        Date now = new Date();
        JcaX509v2CRLBuilder builder = new JcaX509v2CRLBuilder(issuer.certificate(), now);
        builder.setNextUpdate(Date.from(Instant.now().plus(Duration.ofDays(30))));
        for (var entry : revocations.entrySet()) {
            builder.addCRLEntry(entry.getKey(), entry.getValue().date(), entry.getValue().reason());
        }
        builder.addExtension(Extension.cRLNumber, false,
                new CRLNumber(BigInteger.valueOf(System.currentTimeMillis())));
        builder.addExtension(Extension.authorityKeyIdentifier, false,
                new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(issuer.certificate()));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(PROVIDER)
                .build(issuer.privateKey());
        X509CRL crl = new org.bouncycastle.cert.jcajce.JcaX509CRLConverter()
                .setProvider(PROVIDER)
                .getCRL(builder.build(signer));
        CertificateUtils.writePem(crl, output);
    }

    private X509Certificate createRootCertificate(X500Name subject, KeyPair keys) throws Exception {
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                subject, randomSerial(),
                Date.from(now.minus(Duration.ofMinutes(5))),
                Date.from(now.plus(Duration.ofDays(3650))),
                subject, keys.getPublic());
        //prvi subject ko je izdao (issuer), drugi subject kome pripada (subject)

        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(1));
        builder.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        builder.addExtension(Extension.subjectKeyIdentifier, false,
                ext.createSubjectKeyIdentifier(keys.getPublic()));
        builder.addExtension(Extension.authorityKeyIdentifier, false,
                ext.createAuthorityKeyIdentifier(keys.getPublic()));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(PROVIDER).build(keys.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().setProvider(PROVIDER)
                .getCertificate(builder.build(signer));
        cert.verify(keys.getPublic());
        return cert;
    }

    private X509Certificate createSubCaCertificate(X500Name subject,
                                                   PublicKey publicKey,
                                                   X509Certificate rootCert,
                                                   PrivateKey rootPrivateKey) throws Exception {
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                rootCert, randomSerial(),
                Date.from(now.minus(Duration.ofMinutes(5))),
                Date.from(now.plus(Duration.ofDays(1825))),
                subject, publicKey);

        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        builder.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        builder.addExtension(Extension.subjectKeyIdentifier, false,
                ext.createSubjectKeyIdentifier(publicKey));
        builder.addExtension(Extension.authorityKeyIdentifier, false,
                ext.createAuthorityKeyIdentifier(rootCert));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(PROVIDER).build(rootPrivateKey);
        X509Certificate cert = new JcaX509CertificateConverter().setProvider(PROVIDER)
                .getCertificate(builder.build(signer));
        cert.verify(rootCert.getPublicKey());
        return cert;
    }

    private void saveIdentity(Path path,
                              String alias,
                              PrivateKey key,
                              X509Certificate[] chain) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setKeyEntry(alias, key, masterPassword, chain);
        try (var out = Files.newOutputStream(path)) {
            store.store(out, masterPassword);
        }
    }

    private CAIdentity loadIdentity(Path path, String alias) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(path)) {
            store.load(in, masterPassword);
        }
        PrivateKey key = (PrivateKey) store.getKey(alias, masterPassword);
        X509Certificate cert = (X509Certificate) store.getCertificate(alias);
        if (key == null || cert == null) {
            throw new KeyStoreException("Nedostaje CA ključ ili sertifikat za " + alias);
        }
        return new CAIdentity(alias, key, cert);
    }

    @SuppressWarnings("unchecked")
    private Map<BigInteger, RevocationRecord> loadRevocations(Path path) throws IOException {
        if (!Files.exists(path)) return new LinkedHashMap<>();
        try (ObjectInputStream in = new ObjectInputStream(Files.newInputStream(path))) {
            return (Map<BigInteger, RevocationRecord>) in.readObject();
        } catch (ClassNotFoundException e) {
            throw new IOException("Ne mogu učitati evidenciju povučenih sertifikata.", e);
        }
    }

    private void saveRevocations(Path path, Map<BigInteger, RevocationRecord> revocations) throws IOException {
        try (ObjectOutputStream out = new ObjectOutputStream(Files.newOutputStream(path))) {
            out.writeObject(revocations);
        }
    }

    private BigInteger randomSerial() {
        BigInteger serial;
        do {
            serial = new BigInteger(160, new SecureRandom()).abs();
        } while (serial.equals(BigInteger.ZERO));
        return serial;
    }

    private record CAIdentity(String alias, PrivateKey privateKey, X509Certificate certificate) {}

    private record RevocationRecord(Date date, int reason) implements java.io.Serializable {}
}
