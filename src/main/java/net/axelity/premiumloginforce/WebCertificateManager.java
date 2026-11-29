package net.axelity.premiumloginforce;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import java.io.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;

/** Creates and loads a persistent self-signed TLS certificate for the optional local web console. */
public final class WebCertificateManager {
    private final File keyStoreFile;
    private final File passwordFile;
    private final CryptoUtil crypto;
    private final SecureRandom random = new SecureRandom();

    public WebCertificateManager(File dataFolder, CryptoUtil crypto) {
        this.keyStoreFile = new File(dataFolder, "web-panel.p12");
        this.passwordFile = new File(dataFolder, "web-panel.secret");
        this.crypto = crypto;
    }

    public SSLContext createContext(String host) throws Exception {
        char[] password = loadOrCreatePassword();
        if (!keyStoreFile.isFile()) generate(host, password);
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(keyStoreFile)) { store.load(in, password); }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(store, password);
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(kmf.getKeyManagers(), null, random);
        return context;
    }

    private char[] loadOrCreatePassword() throws Exception {
        if (passwordFile.isFile()) {
            String plain = crypto.decrypt(Files.readString(passwordFile.toPath(), StandardCharsets.UTF_8).trim());
            if (plain == null || plain.length() < 20) throw new IllegalStateException("web-panel.secret invalido");
            return plain.toCharArray();
        }
        byte[] bytes = new byte[32]; random.nextBytes(bytes);
        String password = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        Files.writeString(passwordFile.toPath(), crypto.encrypt(password), StandardCharsets.UTF_8);
        return password.toCharArray();
    }

    private void generate(String host, char[] password) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(3072, random);
        KeyPair pair = gen.generateKeyPair();
        Instant now = Instant.now();
        X500Name subject = new X500Name("CN=" + sanitize(host) + ", O=PremiumLoginForce, OU=Local Security Console");
        BigInteger serial = new BigInteger(160, random).abs();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                subject, serial, Date.from(now.minus(1, ChronoUnit.DAYS)), Date.from(now.plus(825, ChronoUnit.DAYS)), subject, pair.getPublic());
        BouncyCastleProvider provider = new BouncyCastleProvider();
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider(provider).build(pair.getPrivate());
        X509CertificateHolder holder = builder.build(signer);
        X509Certificate cert = new JcaX509CertificateConverter().setProvider(provider).getCertificate(holder);
        cert.checkValidity(new Date());
        cert.verify(pair.getPublic());
        KeyStore store = KeyStore.getInstance("PKCS12"); store.load(null, null);
        store.setKeyEntry("premiumloginforce", pair.getPrivate(), password, new java.security.cert.Certificate[]{cert});
        try (OutputStream out = new FileOutputStream(keyStoreFile)) { store.store(out, password); }
    }

    private String sanitize(String host) { return host == null ? "localhost" : host.replaceAll("[^A-Za-z0-9._:-]", "_"); }
}
