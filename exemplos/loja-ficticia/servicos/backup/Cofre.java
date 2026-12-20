// DEMO FICTÍCIA — cifra de backups (Java)
package demo.loja;

import java.security.KeyPairGenerator;
import javax.crypto.KeyAgreement;

public class Cofre {
    KeyPairGenerator gerador() throws Exception {
        return KeyPairGenerator.getInstance("RSA");
    }

    KeyAgreement acordo() throws Exception {
        return KeyAgreement.getInstance("ECDH");
    }
}
