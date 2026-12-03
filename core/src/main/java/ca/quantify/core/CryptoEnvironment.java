package ca.quantify.core;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Provider changes are process-local, including on Android. No device settings change. */
final class CryptoEnvironment {
    private CryptoEnvironment() {}

    static synchronized String prepare() throws GeneralSecurityException {
        Provider current = Security.getProvider("BC");
        if (!(current instanceof BouncyCastleProvider)
                || current.getVersion() != 1.87) {
            if (current != null) Security.removeProvider("BC");
            if (Security.insertProviderAt(new BouncyCastleProvider(), 1) != 1) {
                throw new GeneralSecurityException("Cannot install the pinned ML-DSA provider.");
            }
        } else if (Security.getProviders()[0] != current) {
            Security.removeProvider("BC");
            if (Security.insertProviderAt(current, 1) != 1) {
                throw new GeneralSecurityException("Cannot select the pinned ML-DSA provider.");
            }
        }
        Provider signer = Signature.getInstance("ML-DSA").getProvider();
        Provider keys = KeyFactory.getInstance("ML-DSA").getProvider();
        if (!(signer instanceof BouncyCastleProvider) || signer != keys) {
            throw new GeneralSecurityException("Unexpected ML-DSA provider.");
        }
        return signer.getName() + " " + signer.getVersion();
    }
}
