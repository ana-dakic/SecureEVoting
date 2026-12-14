package evote.model;

import java.io.Serializable;
import java.util.Arrays;

public class UserAccount implements Serializable {
    private final String id;
    private final Role role;
    private final String loginName;
    private final String displayName;
    private final String organizationName;
    private final String identificationNumber;
    private final String firstName;
    private final String lastName;
    private final byte[] passwordSalt;
    private final byte[] passwordHash;
    private final String certificatePath;
    private final String encryptedPrivateKeyPath;
    private final String certificateFingerprint;
    private int failedLoginAttempts;
    private boolean revoked;

    public UserAccount(String id,
                       Role role,
                       String loginName,
                       String displayName,
                       String organizationName,
                       String identificationNumber,
                       String firstName,
                       String lastName,
                       byte[] passwordSalt,
                       byte[] passwordHash,
                       String certificatePath,
                       String encryptedPrivateKeyPath,
                       String certificateFingerprint) {
        this.id = id;
        this.role = role;
        this.loginName = loginName;
        this.displayName = displayName;
        this.organizationName = organizationName;
        this.identificationNumber = identificationNumber;
        this.firstName = firstName;
        this.lastName = lastName;
        this.passwordSalt = passwordSalt;
        this.passwordHash = passwordHash;
        this.certificatePath = certificatePath;
        this.encryptedPrivateKeyPath = encryptedPrivateKeyPath;
        this.certificateFingerprint = certificateFingerprint;
    }

    public String getId() { return id; }
    public Role getRole() { return role; }
    public String getLoginName() { return loginName; }
    public String getDisplayName() { return displayName; }
    public String getOrganizationName() { return organizationName; }
    public String getIdentificationNumber() { return identificationNumber; }
    public String getFirstName() { return firstName; }
    public String getLastName() { return lastName; }
    public byte[] getPasswordSalt() { return Arrays.copyOf(passwordSalt, passwordSalt.length); }
    public byte[] getPasswordHash() { return Arrays.copyOf(passwordHash, passwordHash.length); }
    public String getCertificatePath() { return certificatePath; }
    public String getEncryptedPrivateKeyPath() { return encryptedPrivateKeyPath; }
    public String getCertificateFingerprint() { return certificateFingerprint; }
    public int getFailedLoginAttempts() { return failedLoginAttempts; }
    public boolean isRevoked() { return revoked; }

    public void incrementFailedLoginAttempts() { failedLoginAttempts++; }
    public void resetFailedLoginAttempts() { failedLoginAttempts = 0; }
    public void markRevoked() { revoked = true; }
}
