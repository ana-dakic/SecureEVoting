package evote.model;

import java.util.Arrays;

public class AuthSession implements AutoCloseable {
    private final UserAccount user;
    private final char[] password;

    public AuthSession(UserAccount user, char[] password) {
        this.user = user;
        this.password = Arrays.copyOf(password, password.length);
    }

    public UserAccount getUser() { return user; }
    public char[] passwordCopy() { return Arrays.copyOf(password, password.length); }

    @Override
    public void close() {
        Arrays.fill(password, '\0');
    }
}
