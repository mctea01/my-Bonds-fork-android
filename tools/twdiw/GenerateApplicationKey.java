import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

/** Build-only provisioning of a caller-owned P-256 application key. Never prints private material. */
public class GenerateApplicationKey {
    private static final String PRIVATE = "DIW_TWDIW_APP_PRIVATE_KEY";
    private static final String PUBLIC = "DIW_TWDIW_APP_PUBLIC_KEY";

    private static class SetupException extends Exception {
        SetupException(String message) { super(message); }
    }

    public static void main(String[] args) {
        try {
            if (args.length < 1) throw new SetupException("Expected the generated-source directory");
            generate(Path.of(args[0]));
        } catch (SetupException error) {
            System.err.println("TWDIW application key setup failed: " + error.getMessage());
            System.exit(1);
        } catch (Exception error) {
            System.err.println("TWDIW application key setup failed: invalid key material or mismatched pair");
            System.exit(1);
        }
    }

    private static String setting(String name) {
        String value = System.getenv(name);
        return value == null ? "" : value.trim();
    }

    private static byte[] der(String input, String label) throws SetupException {
        String begin = "-----BEGIN " + label + "-----";
        String end = "-----END " + label + "-----";
        if (input.contains("-----")) {
            if (!input.startsWith(begin) || !input.endsWith(end)) {
                throw new SetupException("Use PKCS#8 PRIVATE KEY and SPKI PUBLIC KEY PEM, or Base64 DER");
            }
            input = input.substring(begin.length(), input.length() - end.length());
        }
        return Base64.getDecoder().decode(input.replaceAll("\\s", ""));
    }

    private static void secure(Path path) throws Exception {
        if (Files.getFileStore(path).supportsFileAttributeView("posix")) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        }
    }

    private static void write(Path path, byte[] value) throws Exception {
        Files.createDirectories(path.getParent());
        if (Files.exists(path) && Arrays.equals(Files.readAllBytes(path), value)) {
            secure(path);
            return;
        }
        Path temporary = Files.createTempFile(path.getParent(), ".twdiw-", ".tmp");
        try {
            secure(temporary);
            Files.write(temporary, value);
            try {
                Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException error) {
                Files.move(temporary, path, StandardCopyOption.REPLACE_EXISTING);
            }
            secure(path);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static boolean sameCurve(ECParameterSpec actual, ECParameterSpec expected) {
        return actual.getCurve().equals(expected.getCurve()) && actual.getGenerator().equals(expected.getGenerator())
                && actual.getOrder().equals(expected.getOrder()) && actual.getCofactor() == expected.getCofactor();
    }

    private static void generate(Path output) throws Exception {
        String privateText = setting(PRIVATE);
        String publicText = setting(PUBLIC);
        if (privateText.isEmpty() != publicText.isEmpty()) {
            throw new SetupException(PRIVATE + " and " + PUBLIC + " must be supplied together, or both left blank");
        }
        Path target = output.resolve("diw/wallet/app/BuiltInTwdiwApplicationKey.kt");
        // No key supplied is the default: ship an empty built-in so the wallet sends no TWDIW application
        // signature at all. A genuine TWDIW-registered partner key is injected only by supplying both
        // DIW_TWDIW_APP_PRIVATE_KEY (PKCS#8) and DIW_TWDIW_APP_PUBLIC_KEY (SPKI) at build time. The wallet
        // never self-generates a key and never asserts the official app identity with a key moda has not
        // registered.
        if (privateText.isEmpty()) {
            String source = "package diw.wallet.app\n\n"
                    + "/** Generated from build-time application key settings; never commit. */\n"
                    + "internal object BuiltInTwdiwApplicationKey {\n"
                    + "    const val publicKeySpkiBase64 = \"\"\n"
                    + "    const val privateKeyPkcs8Base64 = \"\"\n"
                    + "    const val source = \"none\"\n"
                    + "}\n";
            write(target, source.getBytes(StandardCharsets.UTF_8));
            System.out.println("TWDIW application key: none (no build-time key supplied; no application signature is sent)");
            return;
        }
        KeyFactory factory = KeyFactory.getInstance("EC");
        ECPrivateKey privateKey = (ECPrivateKey) factory.generatePrivate(new PKCS8EncodedKeySpec(der(privateText, "PRIVATE KEY")));
        ECPublicKey publicKey = (ECPublicKey) factory.generatePublic(new X509EncodedKeySpec(der(publicText, "PUBLIC KEY")));
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec p256 = parameters.getParameterSpec(ECParameterSpec.class);
        if (!sameCurve(privateKey.getParams(), p256) || !sameCurve(publicKey.getParams(), p256)) {
            throw new SetupException("Application signing keys must use P-256 (secp256r1)");
        }
        byte[] challenge = "DIW application key-pair validation".getBytes(StandardCharsets.UTF_8);
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(privateKey);
        signature.update(challenge);
        byte[] proof = signature.sign();
        signature.initVerify(publicKey);
        signature.update(challenge);
        if (!signature.verify(proof)) throw new SetupException("The supplied public and private keys do not match");
        String publicBase64 = Base64.getEncoder().encodeToString(publicKey.getEncoded());
        String privateBase64 = Base64.getEncoder().encodeToString(privateKey.getEncoded());
        String source = "package diw.wallet.app\n\n"
                + "/** Generated from build-time application key settings; never commit. */\n"
                + "internal object BuiltInTwdiwApplicationKey {\n"
                + "    const val publicKeySpkiBase64 = \"" + publicBase64 + "\"\n"
                + "    const val privateKeyPkcs8Base64 = \"" + privateBase64 + "\"\n"
                + "    const val source = \"provided\"\n"
                + "}\n";
        write(target, source.getBytes(StandardCharsets.UTF_8));
        String keyId = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(publicBase64.getBytes(StandardCharsets.UTF_8)));
        System.out.println("TWDIW application key: provided; public keyId=" + keyId);
    }
}
