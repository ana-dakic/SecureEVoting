package evote.storage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

public final class DataPaths {
    public static final Path DATA = Path.of("data");
    public static final Path STATE = DATA.resolve("state.ser");
    public static final Path USERS = DATA.resolve("users");
    public static final Path CERTIFICATES = DATA.resolve("certificates");
    public static final Path PRIVATE_KEYS = DATA.resolve("private-keys");
    public static final Path CA = DATA.resolve("ca");
    public static final Path CRL = DATA.resolve("crl");
    public static final Path VOTES = DATA.resolve("votes");
    public static final Path METADATA = DATA.resolve("metadata");
    public static final Path SYSTEM = DATA.resolve("system");
    public static final Path EXPORTS = Path.of("exports");

    private DataPaths() {}

    public static void ensureAll() throws IOException {
        Files.createDirectories(DATA);
        Files.createDirectories(USERS);
        Files.createDirectories(CERTIFICATES);
        Files.createDirectories(PRIVATE_KEYS);
        Files.createDirectories(CA);
        Files.createDirectories(CRL);
        Files.createDirectories(VOTES);
        Files.createDirectories(METADATA);
        Files.createDirectories(SYSTEM);
        Files.createDirectories(EXPORTS);
    }
}
