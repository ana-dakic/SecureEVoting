package evote.storage;

import evote.crypto.ProtectedFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

public class SystemSecretStore {
    private static final Path HMAC_SECRET = DataPaths.SYSTEM.resolve("metadata-hmac.key.enc");

    public byte[] loadOrCreate(char[] masterPassword) throws GeneralSecurityException, IOException {
        if (Files.exists(HMAC_SECRET)) {
            return ProtectedFile.decryptFromFile(HMAC_SECRET, masterPassword);
        }
        byte[] secret = new byte[32];
        new SecureRandom().nextBytes(secret);
        ProtectedFile.encryptToFile(secret, masterPassword, HMAC_SECRET);
        return secret;
    }
}
