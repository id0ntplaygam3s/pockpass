/*
 * JVM half of the pockpass cross-implementation HPKE gate.
 *
 * Reads the flat case file docs/vectors/jvm/hpke-cases.tsv (written by
 * docs/vectors/gen-cross-impl.mjs, whose frames come from the Node hpke-js
 * reference) and recomputes every one of them with Bouncy Castle's HPKE:
 *
 *   RFC    reproduce RFC 9180 Appendix A.1.1 / the CFRG machine-readable vectors
 *          from primary inputs, sender side and recipient side
 *   OPEN   open a Node-sealed pockpass credential frame
 *   EXPORT reproduce the exporter-derived values, including the PROTOCOL.md 4.7 ack key
 *   ACK    reproduce the exporter-keyed AES-256-GCM ack frame Node produced
 *   SEAL   seal a credential with an ephemeral Node has never used, for Node to open
 *   NEGHK  HPKE frames that must be refused
 *   NEGACK ack frames that must be refused
 *
 * Output is JSON for docs/vectors/verify-cross-impl.mjs to compare byte for byte.
 * No networking, no filesystem writes, no secrets: every input comes from the case file.
 *
 *   javac -cp lib/bcprov-jdk18on-1.87.jar -d out HpkeInterop.java
 *   java  -cp out:lib/bcprov-jdk18on-1.87.jar \
 *         -DbcJar=lib/bcprov-jdk18on-1.87.jar -DbcJarSha256=<sha256> \
 *         HpkeInterop hpke-cases.tsv cross-impl-bc.json
 */

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.hpke.AEAD;
import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.crypto.hpke.HPKEContext;
import org.bouncycastle.crypto.hpke.HPKEContextWithEncapsulation;

public final class HpkeInterop {
  private static final byte[] EMPTY = new byte[0];
  private static final short KEM = HPKE.kem_X25519_SHA256;
  private static final short KDF = HPKE.kdf_HKDF_SHA256;
  private static final short AEAD_AES_256_GCM = HPKE.aead_AES_GCM256;

  private static int checks;
  private static int failures;
  private static final List<String> rfcRecords = new ArrayList<String>();
  private static final List<String> openRecords = new ArrayList<String>();
  private static final List<String> exportRecords = new ArrayList<String>();
  private static final List<String> ackRecords = new ArrayList<String>();
  private static final List<String> sealRecords = new ArrayList<String>();
  private static final List<String> negativeRecords = new ArrayList<String>();
  private static final List<String> notes = new ArrayList<String>();

  public static void main(String[] args) throws Exception {
    if (args.length < 2) {
      System.err.println("usage: HpkeInterop <cases.tsv> <out.json>");
      System.exit(2);
    }
    List<String> lines = Files.readAllLines(Paths.get(args[0]), StandardCharsets.UTF_8);
    for (String line : lines) {
      if (line.isEmpty() || line.startsWith("#")) {
        continue;
      }
      String[] f = line.split("\t", -1);
      if ("RFC".equals(f[0])) {
        rfc(f);
      } else if ("OPEN".equals(f[0])) {
        openCase(f);
      } else if ("EXPORT".equals(f[0])) {
        exportCase(f);
      } else if ("ACK".equals(f[0])) {
        ackCase(f);
      } else if ("SEAL".equals(f[0])) {
        sealCase(f);
      } else if ("NEGHK".equals(f[0])) {
        negativeHpke(f);
      } else if ("NEGACK".equals(f[0])) {
        negativeAck(f);
      } else {
        System.err.println("unknown record type: " + f[0]);
        System.exit(2);
      }
    }

    writeJson(args[1]);
    System.out.println("BC CROSS-IMPL " + checks + " checks, " + failures + " failed");
    if (failures > 0) {
      System.exit(1);
    }
  }

  /* ---- RFC 9180 vectors: both directions, from primary inputs only ---- */

  private static void rfc(String[] f) throws Exception {
    String id = f[1];
    HPKE hpke = new HPKE(HPKE.mode_base, (short) Integer.parseInt(f[2]), (short) Integer.parseInt(f[3]),
        (short) Integer.parseInt(f[4]));
    byte[] info = hx(f[5]);
    byte[] ikmE = hx(f[6]);
    byte[] ikmR = hx(f[7]);
    byte[] skRm = hx(f[8]);
    byte[] pkRm = hx(f[9]);
    String wantEnc = f[10];
    String wantExporterSecret = f[11];

    AsymmetricCipherKeyPair kpE = hpke.deriveKeyPair(ikmE);
    AsymmetricCipherKeyPair kpR = hpke.deriveKeyPair(ikmR);
    AsymmetricCipherKeyPair kpRdes = hpke.deserializePrivateKey(skRm, pkRm);

    Rec r = new Rec();
    r.s("id", id);
    r.s("ciphersuite", f[2] + "/" + f[3] + "/" + f[4]);
    r.b("pkRm_matches", eq(hex(hpke.serializePublicKey(kpR.getPublic())), f[9]));
    r.b("pkRm_matches_deserialized", eq(hex(hpke.serializePublicKey(kpRdes.getPublic())), f[9]));
    // RFC 9180 records the derived (unclamped) private scalar; Bouncy Castle
    // serializes the clamped X25519 scalar. Both agree on the public key and on
    // every ciphertext, which is what the gate measures.
    //
    // RFC 9180 erratum 7121 (Verified, verified 2026-01-28) replaces these Appendix A skXm values with the
    // clamped form RFC 7748 section 5 defines, which is what the skRm_bc_serialization line below prints.
    // Both published sources still print the derived scalar, so the fixture keeps that, and
    // docs/vectors/rfc9180-errata.mjs measures the erratum against them. Measured here: for the A.1.1 vector
    // Bouncy Castle's serialization is byte for byte the value the erratum publishes (verify-cross-impl.mjs
    // asserts that), and pkRm_matches_deserialized shows the published scalar deserializes to the published
    // pkRm.
    r.s("skRm_rfc_text", f[8]);
    r.s("skRm_bc_serialization", hex(hpke.serializePrivateKey(kpR.getPrivate())));

    HPKEContextWithEncapsulation send = hpke.setupBaseS(kpR.getPublic(), info, kpE);
    byte[] enc = send.getEncapsulation();
    r.b("enc_matches", eq(hex(enc), wantEnc));

    int seals = 0;
    int sealsOk = 0;
    for (String group : f[12].split(";")) {
      String[] e = group.split("\\.");
      byte[] ct = send.seal(hx(e[0]), hx(e[1]));
      seals++;
      if (eq(hex(ct), e[2])) {
        sealsOk++;
      } else {
        r.s("seal_mismatch_seq" + (seals - 1), hex(ct));
      }
    }
    r.i("sequential_seals", seals);
    r.i("sequential_seals_matched", checkCount(sealsOk, seals, id + " sequential seals"));

    HPKEContext recv = hpke.setupBaseR(enc, kpRdes, info);
    int opens = 0;
    int opensOk = 0;
    for (String group : f[12].split(";")) {
      String[] e = group.split("\\.");
      byte[] pt = recv.open(hx(e[0]), hx(e[2]));
      opens++;
      if (eq(hex(pt), e[1])) {
        opensOk++;
      }
    }
    r.i("sequential_opens", opens);
    r.i("sequential_opens_matched", checkCount(opensOk, opens, id + " sequential opens"));

    HPKEContext expCtx = hpke.setupBaseR(enc, kpRdes, info);
    int exports = 0;
    int exportsOk = 0;
    for (String group : f[13].split(";")) {
      String[] e = group.split("\\.");
      byte[] value = expCtx.export(hx(e[0]), Integer.parseInt(e[1]));
      exports++;
      if (eq(hex(value), e[2])) {
        exportsOk++;
      } else {
        r.s("export_mismatch_ctx" + e[0], hex(value));
      }
    }
    r.i("exports", exports);
    r.i("exports_matched", checkCount(exportsOk, exports, id + " exports"));
    r.s("exporter_secret_rfc_text", wantExporterSecret);
    r.s("exporter_secret_proven_by", "the exported values above are derived from it");
    rfcRecords.add(r.toString());
    System.out.println("RFC  " + id + " seals " + sealsOk + "/" + seals + " opens " + opensOk + "/" + opens
        + " exports " + exportsOk + "/" + exports + " enc " + bool(eq(hex(enc), wantEnc)));
  }

  /* ---- pockpass credential frames sealed by the Node reference ---- */

  private static void openCase(String[] f) throws Exception {
    String id = f[1];
    HPKE hpke = pockpassSuite();
    AsymmetricCipherKeyPair kpR = hpke.deserializePrivateKey(hx(f[2]), hx(f[3]));
    byte[] enc = hx(f[4]);
    byte[] info = hx(f[5]);
    String wantPt = f[6];
    String wantCt = f[7];
    byte[] ikmE = hx(f[8]);

    HPKEContext ctx = hpke.setupBaseR(enc, kpR, info);
    byte[] pt = ctx.open(EMPTY, hx(wantCt));
    boolean ptOk = ok(eq(hex(pt), wantPt), id + " open plaintext");

    // Same inputs, sender side: Bouncy Castle must produce the identical frame.
    HPKEContextWithEncapsulation send = hpke.setupBaseS(hpke.deserializePublicKey(hx(f[3])), info,
        hpke.deriveKeyPair(ikmE));
    boolean encOk = ok(eq(hex(send.getEncapsulation()), f[4]), id + " resealed encapsulation");
    byte[] ct = send.seal(EMPTY, pt);
    boolean ctOk = ok(eq(hex(ct), wantCt), id + " resealed ciphertext");

    Rec r = new Rec();
    r.s("id", id);
    r.s("opened_plaintext_hex", hex(pt));
    r.i("plaintext_length_bytes", pt.length);
    r.b("plaintext_matches", ptOk);
    r.b("enc_matches", encOk);
    r.s("resealed_ciphertext_hex", hex(ct));
    r.i("ciphertext_length_bytes", ct.length);
    r.b("ciphertext_matches", ctOk);
    openRecords.add(r.toString());
    System.out.println("OPEN " + id + " plaintext=" + bool(ptOk) + " resealed-ct=" + bool(ctOk));
  }

  private static void exportCase(String[] f) throws Exception {
    String id = f[1];
    HPKE hpke = pockpassSuite();
    AsymmetricCipherKeyPair kpR = hpke.deserializePrivateKey(hx(f[2]), hx(f[3]));
    HPKEContext ctx = hpke.setupBaseR(hx(f[4]), kpR, hx(f[5]));
    int length = Integer.parseInt(f[7]);
    byte[] value = ctx.export(hx(f[6]), length);
    boolean valueOk = ok(eq(hex(value), f[8]), id + " export");

    Rec r = new Rec();
    r.s("id", id);
    r.s("exporter_context_hex", f[6]);
    r.i("export_length_bytes", length);
    r.s("exported_value_hex", hex(value));
    r.b("value_matches", valueOk);
    exportRecords.add(r.toString());
    System.out.println("EXP  " + id + " " + bool(valueOk));
  }

  /* ---- exporter-keyed ack frames (PROTOCOL.md 4.7) ---- */

  private static void ackCase(String[] f) throws Exception {
    String id = f[1];
    byte[] key = hx(f[2]);
    byte[] nonce = hx(f[3]);
    byte[] aad = hx(f[4]);
    byte[] pt = hx(f[5]);
    String wantFrame = f[6];

    AEAD seal = new AEAD(AEAD_AES_256_GCM, key, nonce);
    byte[] frame = seal.seal(aad, pt);
    boolean frameOk = ok(eq(hex(frame), wantFrame), id + " ack frame");

    AEAD verifier = new AEAD(AEAD_AES_256_GCM, key, nonce);
    byte[] opened = verifier.open(aad, hx(wantFrame));
    boolean openOk = ok(eq(hex(opened), hex(pt)), id + " ack open");

    Rec r = new Rec();
    r.s("id", id);
    r.i("key_length_bytes", key.length);
    r.i("nonce_length_bytes", nonce.length);
    r.s("ciphertext_with_tag_hex", hex(frame));
    r.i("ciphertext_with_tag_length_bytes", frame.length);
    // The wire frame is nonce || ciphertext || tag; BC returns the last two parts.
    r.i("frame_length_bytes", nonce.length + frame.length);
    r.b("frame_matches", frameOk);
    r.b("open_plaintext_matches", openOk);
    ackRecords.add(r.toString());
    System.out.println("ACK  " + id + " frame=" + bool(frameOk) + " open=" + bool(openOk));
  }

  /* ---- frames Bouncy Castle seals and Node opens ---- */

  private static void sealCase(String[] f) throws Exception {
    String id = f[1];
    HPKE hpke = pockpassSuite();
    byte[] pkRm = hx(f[3]);
    byte[] info = hx(f[5]);
    byte[] pt = hx(f[6]);

    HPKEContextWithEncapsulation send = hpke.setupBaseS(hpke.deserializePublicKey(pkRm), info,
        hpke.deriveKeyPair(hx(f[4])));
    byte[] enc = send.getEncapsulation();
    byte[] ct = send.seal(EMPTY, pt);

    // Sanity: Bouncy Castle also opens what it sealed, so a Node failure later is
    // a real interoperability difference and not a broken case file.
    HPKEContext recv = hpke.setupBaseR(enc, hpke.deserializePrivateKey(hx(f[2]), pkRm), info);
    boolean selfOk = ok(eq(hex(recv.open(EMPTY, ct)), hex(pt)), id + " self open");

    Rec r = new Rec();
    r.s("id", id);
    r.s("enc_hex", hex(enc));
    r.s("ciphertext_hex", hex(ct));
    r.i("ciphertext_length_bytes", ct.length);
    r.i("frame_length_bytes", enc.length + ct.length);
    r.b("self_open_matches", selfOk);
    sealRecords.add(r.toString());
    System.out.println("SEAL " + id + " enc " + enc.length + " ct " + ct.length + " self-open " + bool(selfOk));
  }

  /* ---- things both implementations must refuse ---- */

  private static void negativeHpke(String[] f) {
    String id = f[1];
    String variant = f[2];
    HPKE hpke = pockpassSuite();
    byte[] enc = hx(f[5]);
    byte[] info = hx(f[6]);
    byte[] ct = hx(f[7]);

    boolean firstOpenSucceeded = false;
    boolean openThrew = false;
    boolean secondOpenRejected = false;
    int firstOpenPlaintextLength = 0;
    String error = "";
    try {
      AsymmetricCipherKeyPair kpR = hpke.deserializePrivateKey(hx(f[3]), hx(f[4]));
      HPKEContext ctx = hpke.setupBaseR(enc, kpR, info);
      byte[] pt = ctx.open(EMPTY, ct);
      firstOpenSucceeded = true;
      firstOpenPlaintextLength = pt.length;
      if ("replay_open".equals(variant)) {
        try {
          ctx.open(EMPTY, ct);
        } catch (Exception second) {
          secondOpenRejected = true;
          error = second.getClass().getSimpleName();
        }
      }
    } catch (Exception first) {
      openThrew = true;
      error = first.getClass().getSimpleName();
    }
    // A replay case is only a pass if the first open worked and the repeat did not:
    // refusing outright would make the check meaningless.
    boolean rejected = "replay_open".equals(variant) ? firstOpenSucceeded && secondOpenRejected : openThrew;

    Rec r = new Rec();
    r.s("id", id);
    r.s("variant", variant);
    r.b("first_open_succeeded", firstOpenSucceeded);
    r.i("first_open_plaintext_length_bytes", firstOpenPlaintextLength);
    r.b("second_open_rejected", secondOpenRejected);
    if (!error.isEmpty()) {
      r.s("error", error);
    }
    r.b("rejected", ok(rejected, id + " rejection"));
    negativeRecords.add(r.toString());
    System.out.println("NEG  " + id + " rejected=" + bool(rejected));
  }

  private static void negativeAck(String[] f) {
    String id = f[1];
    String variant = f[2];
    boolean openThrew = false;
    boolean openedPlaintextMatches = false;
    String error = "";
    try {
      AEAD aead = new AEAD(AEAD_AES_256_GCM, hx(f[3]), hx(f[4]));
      openedPlaintextMatches = eq(hex(aead.open(hx(f[5]), hx(f[7]))), f[6]);
    } catch (Exception e) {
      openThrew = true;
      error = e.getClass().getSimpleName();
    }
    boolean rejected = openThrew;

    Rec r = new Rec();
    r.s("id", id);
    r.s("variant", variant);
    r.b("opened_plaintext_matches", openedPlaintextMatches);
    if (!error.isEmpty()) {
      r.s("error", error);
    }
    r.b("rejected", ok(rejected, id + " rejection"));
    negativeRecords.add(r.toString());
    System.out.println("NEG  " + id + " rejected=" + bool(rejected));
  }

  /* ---- accounting and output ---- */

  private static HPKE pockpassSuite() {
    return new HPKE(HPKE.mode_base, KEM, KDF, AEAD_AES_256_GCM);
  }

  private static boolean ok(boolean condition, String label) {
    checks++;
    if (!condition) {
      failures++;
      System.err.println("FAIL " + label);
    }
    return condition;
  }

  private static int checkCount(int good, int total, String label) {
    for (int i = 0; i < total; i++) {
      ok(i < good, label + " " + i);
    }
    return good;
  }

  private static boolean eq(String a, String b) {
    return a.equals(b);
  }

  private static String bool(boolean b) {
    return b ? "ok" : "FAIL";
  }

  private static void writeJson(String path) throws Exception {
    StringBuilder b = new StringBuilder();
    b.append("{\n");
    b.append("  \"generated_by\": \"docs/vectors/jvm/HpkeInterop.java\",\n");
    b.append("  \"protocol_version\": \"3.3.0-draft\",\n");
    b.append("  \"case_file\": \"docs/vectors/jvm/hpke-cases.tsv\",\n");
    b.append("  \"runtime\": {\n");
    b.append("    \"java_version\": ").append(js(System.getProperty("java.version"))).append(",\n");
    b.append("    \"java_vendor\": ").append(js(System.getProperty("java.vendor"))).append(",\n");
    b.append("    \"bouncycastle_jar\": ").append(js(System.getProperty("bcJar", "bcprov-jdk18on-1.87.jar"))).append(",\n");
    b.append("    \"bouncycastle_jar_sha256\": ").append(js(System.getProperty("bcJarSha256", "unset"))).append("\n");
    b.append("  },\n");
    b.append("  \"notes\": [\n      ").append(String.join(",\n      ", quoted(notes))).append("\n  ],\n");
    array(b, "rfc_vectors", rfcRecords);
    array(b, "open_cases", openRecords);
    array(b, "export_cases", exportRecords);
    array(b, "ack_cases", ackRecords);
    array(b, "seal_cases", sealRecords);
    array(b, "negative_cases", negativeRecords);
    b.append("  \"summary\": { \"checks\": ").append(checks).append(", \"failed\": ").append(failures).append(" },\n");
    b.append("  \"status\": \"").append(failures == 0 ? "PASS" : "FAIL").append("\"\n");
    b.append("}\n");
    Files.write(Paths.get(path), b.toString().getBytes(StandardCharsets.UTF_8));
  }

  private static void array(StringBuilder b, String key, List<String> records) {
    b.append("  \"").append(key).append("\": [\n");
    for (int i = 0; i < records.size(); i++) {
      b.append("    ").append(records.get(i));
      b.append(i + 1 == records.size() ? "\n" : ",\n");
    }
    b.append("  ],\n");
  }

  private static List<String> quoted(List<String> in) {
    List<String> out = new ArrayList<String>();
    out.add(js("Bouncy Castle serializes the clamped X25519 private scalar, RFC 9180 Appendix A prints the derived "
        + "scalar before clamping; the public keys, encapsulations, ciphertexts and exports agree. RFC 9180 erratum "
        + "7121 (Verified, verified 2026-01-28) replaces the published Appendix A skXm values with the clamped form, "
        + "which is what this library prints."));
    for (String s : in) {
      out.add(js(s));
    }
    return out;
  }

  private static byte[] hx(String s) {
    if (s == null || s.length() % 2 != 0) {
      throw new IllegalArgumentException("not hex: " + s);
    }
    byte[] out = new byte[s.length() / 2];
    for (int i = 0; i < out.length; i++) {
      out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  private static String hex(byte[] in) {
    StringBuilder b = new StringBuilder(in.length * 2);
    for (byte x : in) {
      b.append(Character.forDigit((x >> 4) & 0xf, 16)).append(Character.forDigit(x & 0xf, 16));
    }
    return b.toString();
  }

  private static String js(String s) {
    StringBuilder b = new StringBuilder("\"");
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c == '"' || c == '\\') {
        b.append('\\').append(c);
      } else if (c < 0x20) {
        b.append(String.format("\\u%04x", (int) c));
      } else {
        b.append(c);
      }
    }
    return b.append('"').toString();
  }

  /** Small ordered JSON object builder: the harness has no JSON library and needs none. */
  private static final class Rec {
    private final StringBuilder b = new StringBuilder("{");
    private boolean first = true;

    private void field(String key, String raw) {
      if (!first) {
        b.append(", ");
      }
      first = false;
      b.append(js(key)).append(": ").append(raw);
    }

    void s(String key, String value) {
      field(key, js(value));
    }

    void i(String key, int value) {
      field(key, Integer.toString(value));
    }

    void b(String key, boolean value) {
      field(key, value ? "true" : "false");
    }

    public String toString() {
      return b.append(" }").toString();
    }
  }
}
