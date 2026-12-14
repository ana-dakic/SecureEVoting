package evote.crypto;

import evote.model.UserAccount;

import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;

public final class UserKeyStore {
    private UserKeyStore() {}

    public static void savePrivateKey(PrivateKey privateKey, char[] password, Path path) throws Exception {
        ProtectedFile.encryptToFile(privateKey.getEncoded(), password, path);
    }

    public static PrivateKey loadPrivateKey(UserAccount user, char[] password) throws Exception {
        byte[] encoded = ProtectedFile.decryptFromFile(Path.of(user.getEncryptedPrivateKeyPath()), password);
        try {
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(encoded));
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }
}
