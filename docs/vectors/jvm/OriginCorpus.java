/*
 * Command-line driver for OriginCanonicalise over a candidate list.
 *
 * Input and output are tab-separated files whose string fields are escaped to
 * plain ASCII (backslash-u followed by four hex digits) so that no encoding
 * question can affect the comparison between the JVM stack and the
 * Node/WHATWG stack.
 *
 *   javac OriginCanonicalise.java OriginCorpus.java
 *   java OriginCorpus --emit candidates.tsv > java-results.tsv
 *   java OriginCorpus --check origins-corpus.tsv
 *   java OriginCorpus --punycode punycode-cases.tsv
 *
 * candidates.tsv     : index <TAB> escaped input
 * java-results.tsv   : index <TAB> https_status <TAB> https_value <TAB> http_status <TAB> http_value
 * origins-corpus.tsv : index <TAB> escaped input <TAB> allow_http <TAB> escaped expect (empty when expect_reject)
 * punycode-cases.tsv : index <TAB> escaped lowercased label, for the codec differential
 *                      fuzz in docs/vectors/fuzz-origins.mjs
 *
 * The pinned code point table (unicode-label-classes.tsv) is loaded from the
 * directory of the input file before anything is canonicalised.
 *
 * Used by docs/vectors/gen-origins.mjs, which merges this output with the
 * Node/WHATWG output to produce docs/vectors/origins.json, and by
 * docs/vectors/fuzz-origins.mjs for the A-label grammar differential.
 */

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public final class OriginCorpus {

    private OriginCorpus() {}

    public static void main(String[] args) throws IOException {
        String mode = args.length > 0 ? args[0] : "--emit";
        String file = args.length > 1 ? args[1] : "candidates.tsv";
        List<String> lines = Files.readAllLines(Path.of(file), StandardCharsets.US_ASCII);

        Path classesFile = labelClassesFile(file);
        if (classesFile == null) {
            System.err.println("missing unicode-label-classes.tsv next to " + file);
            System.exit(2);
        }
        OriginCanonicalise.loadLabelClasses(classesFile);
        System.err.println("label-classes: " + classesFile);

        if (mode.equals("--punycode")) {
            for (String line : lines) {
                String[] parts = line.split("\t", -1);
                int index = Integer.parseInt(parts[0]);
                String label = unescape(parts[1]);
                String verdict;
                try {
                    String reason = OriginCanonicalise.checkALabel(label);
                    verdict = reason == null ? "ok" : reason;
                } catch (OriginCanonicalise.OriginException e) {
                    verdict = e.getMessage();
                }
                System.out.println(index + "\t" + verdict);
            }
            return;
        }

        if (mode.equals("--check")) {
            int pass = 0;
            int fail = 0;
            for (String line : lines) {
                String[] parts = line.split("\t", -1);
                int index = Integer.parseInt(parts[0]);
                String input = unescape(parts[1]);
                boolean allowHttp = parts[2].equals("true");
                String expect = parts[3];
                String got;
                try {
                    got = escape(OriginCanonicalise.canonicalise(input, allowHttp));
                } catch (OriginCanonicalise.OriginException e) {
                    got = "";
                    if (expect.isEmpty()) {
                        pass++;
                        continue;
                    }
                }
                if (got.equals(expect)) {
                    pass++;
                } else {
                    fail++;
                    System.out.println("FAIL index=" + index + " input=" + parts[1] + " want=" + expect + " got=" + got);
                }
            }
            System.out.println((fail == 0 ? "PASS " : "FAILED ") + pass + " cases, " + fail + " failures");
            System.exit(fail == 0 ? 0 : 1);
        }

        for (String line : lines) {
            String[] parts = line.split("\t", -1);
            int index = Integer.parseInt(parts[0]);
            String input = unescape(parts[1]);
            String httpsStatus;
            String httpsValue;
            String httpStatus;
            String httpValue;
            try {
                httpsValue = escape(OriginCanonicalise.canonicalise(input, false));
                httpsStatus = "ok";
            } catch (OriginCanonicalise.OriginException e) {
                httpsValue = "";
                httpsStatus = e.getMessage();
            }
            try {
                httpValue = escape(OriginCanonicalise.canonicalise(input, true));
                httpStatus = "ok";
            } catch (OriginCanonicalise.OriginException e) {
                httpValue = "";
                httpStatus = e.getMessage();
            }
            System.out.println(index + "\t" + httpsStatus + "\t" + httpsValue + "\t" + httpStatus + "\t" + httpValue);
        }
    }

    /**
     * unicode-label-classes.tsv is read from the directory of the input file, so a
     * scratch build directory or a repository checkout both work.
     */
    static Path labelClassesFile(String inputFile) {
        Path parent = Path.of(inputFile).toAbsolutePath().getParent();
        if (parent != null) {
            Path candidate = parent.resolve("unicode-label-classes.tsv");
            if (Files.exists(candidate)) {
                return candidate;
            }
        }
        return Files.exists(Path.of("unicode-label-classes.tsv")) ? Path.of("unicode-label-classes.tsv") : null;
    }

    static String escape(String value) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch == '\t' || ch == '\n' || ch == '\r') {
                sb.append('?');
            } else if (ch < 0x20 || ch > 0x7e) {
                sb.append(String.format("\\u%04x", (int) ch));
            } else if (ch == '\\') {
                sb.append("\\\\");
            } else {
                sb.append(ch);
            }
        }
        return sb.toString();
    }

    static String unescape(String value) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch == '\\' && i + 5 < value.length() && value.charAt(i + 1) == 'u') {
                sb.append((char) Integer.parseInt(value.substring(i + 2, i + 6), 16));
                i += 5;
            } else if (ch == '\\' && i + 1 < value.length() && value.charAt(i + 1) == '\\') {
                sb.append('\\');
                i += 1;
            } else {
                sb.append(ch);
            }
        }
        return sb.toString();
    }
}
