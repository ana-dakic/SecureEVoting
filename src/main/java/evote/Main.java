package evote;

import evote.app.ConsoleApp;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Security;

public class Main {
    public static void main(String[] args) {
        try {
            if (Security.getProvider("BC") == null) {
                Security.addProvider(new BouncyCastleProvider());
            }
            new ConsoleApp().run();
        } catch (Exception e) {
            System.err.println("FATALNA GREŠKA: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
