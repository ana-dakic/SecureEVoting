package evote.crypto;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

public final class ProtectedFile {
    private static final int VERSION = 1; //verzija formata datoteke
    private static final int ITERATIONS = 180_000;
    private static final SecureRandom RANDOM = new SecureRandom();

    private ProtectedFile() {}

    public static void encryptToFile(byte[] plaintext, char[] password, Path path)
            throws GeneralSecurityException, IOException {
        byte[] salt = new byte[16];
        byte[] iv = new byte[12];
        RANDOM.nextBytes(salt);
        RANDOM.nextBytes(iv);
        SecretKey key = derive(password, salt);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] ciphertext = cipher.doFinal(plaintext);

        Files.createDirectories(path.getParent());
        try (DataOutputStream out = new DataOutputStream(Files.newOutputStream(path))) {
            out.writeInt(VERSION);
            out.writeInt(salt.length);
            out.write(salt);
            out.writeInt(iv.length);
            out.write(iv);
            out.writeInt(ciphertext.length);
            out.write(ciphertext);
        } finally {
            Arrays.fill(ciphertext, (byte) 0);
        }
    }

    public static byte[] decryptFromFile(Path path, char[] password)
            throws GeneralSecurityException, IOException {
        try (DataInputStream in = new DataInputStream(Files.newInputStream(path))) {
            int version = in.readInt();
            if (version != VERSION) throw new IOException("Nepoznata verzija zaštićene datoteke.");
            byte[] salt = in.readNBytes(in.readInt());
            byte[] iv = in.readNBytes(in.readInt());
            byte[] ciphertext = in.readNBytes(in.readInt());

            SecretKey key = derive(password, salt);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
            return cipher.doFinal(ciphertext);
        }
    }

    private static SecretKey derive(char[] password, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, 256);
        try {
            byte[] encoded = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
            try {
                return new SecretKeySpec(encoded, "AES");
            } finally {
                Arrays.fill(encoded, (byte) 0);
            }
        } finally {
            spec.clearPassword();
        }
    }
}
