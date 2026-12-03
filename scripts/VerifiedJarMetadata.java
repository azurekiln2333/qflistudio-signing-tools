import com.android.apksig.ApkVerifier;
import java.io.File;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Source-launch with the pinned build-tools 35.0.0 lib/apksigner.jar on the class path.
 *
 * The used/ignored distinction and exact signer entry getters are defined in AOSP apksig
 * 184702d9d18877edf9e5296c4e191cf0aa2b5fbb, ApkVerifier.Result.V1SchemeSignerInfo.
 * At that revision V1SchemeVerifier locates exactly META-INF/MANIFEST.MF, without case folding.
 * Only a successful API-23 result and its error-free USED signers authorize exemptions.
 */
public final class VerifiedJarMetadata {
    private static final String MANIFEST = "META-INF/MANIFEST.MF";
    private static final int API_LEVEL = 23;
    private static final int MAX_SIGNERS = 1024;

    private VerifiedJarMetadata() {}

    public static void main(String[] args) {
        try {
            if (args.length != 1) {
                throw new IllegalArgumentException("Expected one APK path");
            }
            System.out.println(inspect(new File(args[0])));
        } catch (Exception exception) {
            // Do not emit partial JSON or turn an unsuccessful verification into evidence.
            System.err.println("Verified JAR metadata inspection failed");
            System.exit(1);
        }
    }

    private static String inspect(File apk) throws Exception {
        ApkVerifier.Result result = new ApkVerifier.Builder(apk)
                .setMinCheckedPlatformVersion(API_LEVEL)
                .setMaxCheckedPlatformVersion(API_LEVEL)
                .build()
                .verify();
        if (!result.isVerified() || !result.isVerifiedUsingV1Scheme() || result.containsErrors()) {
            throw new IllegalStateException("APK did not verify using v1 at API 23");
        }
        List<ApkVerifier.Result.V1SchemeSignerInfo> signers = result.getV1SchemeSigners();
        List<ApkVerifier.Result.V1SchemeSignerInfo> ignored = result.getV1SchemeIgnoredSigners();
        if (signers.isEmpty() || signers.size() > MAX_SIGNERS || ignored.size() > MAX_SIGNERS) {
            throw new IllegalStateException("Invalid number of signer records");
        }
        Set<String> members = new HashSet<>();
        try (ZipFile archive = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> entries = archive.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (!members.add(entry.getName())) {
                    throw new IllegalStateException("Duplicate ZIP member");
                }
            }
        }
        if (!members.contains(MANIFEST)) {
            throw new IllegalStateException("Exact v1 manifest member is missing");
        }
        StringBuilder json = new StringBuilder();
        json.append("{\"schema\":1,\"verified\":true,\"v1Verified\":true,")
                .append("\"minSdkVersion\":23,\"maxSdkVersion\":23,\"manifestFileName\":")
                .append(quote(MANIFEST)).append(",\"signers\":[");
        Set<String> usedMembers = new HashSet<>();
        usedMembers.add(MANIFEST);
        for (int index = 0; index < signers.size(); index++) {
            ApkVerifier.Result.V1SchemeSignerInfo signer = signers.get(index);
            if (signer.containsErrors()) {
                throw new IllegalStateException("Used v1 signer contains errors");
            }
            X509Certificate certificate = signer.getCertificate();
            if (certificate == null) {
                throw new IllegalStateException("Used v1 signer certificate is missing");
            }
            String signatureFile = signer.getSignatureFileName();
            String signatureBlock = signer.getSignatureBlockFileName();
            requireMembers(members, signatureFile, signatureBlock);
            if (!usedMembers.add(signatureFile) || !usedMembers.add(signatureBlock)) {
                throw new IllegalStateException("Repeated used signature member");
            }
            if (index != 0) {
                json.append(',');
            }
            json.append("{\"signatureFileName\":").append(quote(signatureFile))
                    .append(",\"signatureBlockFileName\":").append(quote(signatureBlock))
                    .append(",\"certificateSha256\":")
                    .append(quote(hex(MessageDigest.getInstance("SHA-256")
                            .digest(certificate.getEncoded())))).append('}');
        }
        json.append("],\"ignoredSigners\":[");
        for (int index = 0; index < ignored.size(); index++) {
            ApkVerifier.Result.V1SchemeSignerInfo signer = ignored.get(index);
            String signatureFile = signer.getSignatureFileName();
            String signatureBlock = signer.getSignatureBlockFileName();
            requireMembers(members, signatureFile, signatureBlock);
            if (usedMembers.contains(signatureFile) || usedMembers.contains(signatureBlock)) {
                throw new IllegalStateException("Used and ignored signature members overlap");
            }
            if (index != 0) {
                json.append(',');
            }
            // An ignored signer may contain errors and have no certificate. Its files stay payload.
            json.append("{\"signatureFileName\":").append(quote(signatureFile))
                    .append(",\"signatureBlockFileName\":").append(quote(signatureBlock)).append('}');
        }
        return json.append("]}").toString();
    }

    private static void requireMembers(Set<String> members, String signatureFile, String signatureBlock) {
        if (signatureFile == null || signatureBlock == null
                || !members.contains(signatureFile) || !members.contains(signatureBlock)) {
            throw new IllegalStateException("Verifier signer does not name exact ZIP members");
        }
    }

    private static String hex(byte[] bytes) {
        char[] digits = "0123456789abcdef".toCharArray();
        StringBuilder output = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            int unsigned = value & 0xff;
            output.append(digits[unsigned >>> 4]).append(digits[unsigned & 15]);
        }
        return output.toString();
    }

    private static String quote(String value) {
        StringBuilder output = new StringBuilder("\"");
        char[] digits = "0123456789abcdef".toCharArray();
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (character == '"' || character == '\\') {
                output.append('\\').append(character);
            } else if (character < 0x20 || character > 0x7e) {
                output.append("\\u").append(digits[(character >>> 12) & 15])
                        .append(digits[(character >>> 8) & 15])
                        .append(digits[(character >>> 4) & 15]).append(digits[character & 15]);
            } else {
                output.append(character);
            }
        }
        return output.append('"').toString();
    }
}
