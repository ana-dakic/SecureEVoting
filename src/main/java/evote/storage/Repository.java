package evote.storage;

import evote.model.AppState;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;

public class Repository {
    private final AppState state;

    public Repository() throws IOException {
        this.state = loadState();
    }

    public AppState state() {
        return state;
    }

    private AppState loadState() throws IOException {
        if (!Files.exists(DataPaths.STATE)) {
            return new AppState();
        }
        try (ObjectInputStream in = new ObjectInputStream(Files.newInputStream(DataPaths.STATE))) {
            return (AppState) in.readObject();
        } catch (ClassNotFoundException e) {
            throw new IOException("Ne mogu učitati stanje aplikacije.", e);
        }
    }

    public synchronized void save() throws IOException {
        try (ObjectOutputStream out = new ObjectOutputStream(
                Files.newOutputStream(DataPaths.STATE,
                        StandardOpenOption.CREATE,
                        StandardOpenOption.TRUNCATE_EXISTING))) {
            out.writeObject(state);
        }
    }
}
