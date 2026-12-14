package evote.model;

import java.io.Serializable;
import java.util.LinkedHashMap;
import java.util.Map;

public class AppState implements Serializable {
    private final Map<String, UserAccount> users = new LinkedHashMap<>();
    private final Map<String, Election> elections = new LinkedHashMap<>();

    public Map<String, UserAccount> getUsers() { return users; }
    public Map<String, Election> getElections() { return elections; }
}
