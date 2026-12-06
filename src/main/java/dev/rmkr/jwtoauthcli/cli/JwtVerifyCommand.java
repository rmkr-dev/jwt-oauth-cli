package dev.rmkr.jwtoauthcli.cli;

import dev.rmkr.jwtoauthcli.jwt.JwtSupport;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import java.io.PrintStream;
import java.io.PrintWriter;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.function.Function;

import static dev.rmkr.jwtoauthcli.cli.CliJson.writeJson;

@Command(
    name = "verify",
    description =
        "Verify a JWT signature (HMAC secret, JWKS URL, or local JWKS file) with optional claim checks")
public class JwtVerifyCommand implements Callable<Integer> {

  @Parameters(index = "0", description = "JWT string")
  String token;

  @Option(
      names = "--secret",
      description =
          "HMAC shared secret for HS256/HS384/HS512 (prefer env JWT_OAUTH_HMAC_SECRET)")
  String secret;

  @Option(names = "--jwks-url", description = "JWKS URL for RS/ES verification by kid/alg")
  String jwksUrl;

  @Option(
      names = "--jwks-file",
      description = "Local JWKS or single public JWK file for RS/PS/ES verification (offline)")
  String jwksFile;

  @Option(names = "--iss", description = "Expected issuer (iss) claim")
  String iss;

  @Option(names = "--aud", description = "Expected audience (aud) claim")
  String aud;

  @Option(
      names = "--exp-leeway-seconds",
      description = "Clock skew leeway in seconds for exp and nbf claims (default: ${DEFAULT-VALUE})",
      defaultValue = "60")
  long expLeewaySeconds;

  @Option(
      names = {"-c", "--compact"},
      description = "Print compact single-line JSON")
  boolean compact;

  PrintStream out = System.out;
  PrintStream errStream = System.err;
  Function<String, String> envLookup = System::getenv;

  @Override
  public Integer call() {
    PrintWriter err = new PrintWriter(errStream, true);
    try {
      boolean hasJwksUrl = jwksUrl != null && !jwksUrl.isEmpty();
      boolean hasJwksFile = jwksFile != null && !jwksFile.isEmpty();
      String hmac = secret;
      // Only fall back to JWT_OAUTH_HMAC_SECRET when no JWKS verification source was given.
      if ((hmac == null || hmac.isEmpty()) && !hasJwksUrl && !hasJwksFile) {
        hmac = envLookup.apply("JWT_OAUTH_HMAC_SECRET");
      }

      Map<String, Object> options = new LinkedHashMap<>();
      if (hmac != null && !hmac.isEmpty()) {
        options.put("secret", hmac);
      }
      if (hasJwksUrl) {
        options.put("jwksUrl", jwksUrl);
      }
      if (hasJwksFile) {
        options.put("jwksFile", jwksFile);
      }
      if (iss != null && !iss.isEmpty()) {
        options.put("iss", iss);
      }
      if (aud != null && !aud.isEmpty()) {
        options.put("aud", aud);
      }
      options.put("expLeewaySeconds", expLeewaySeconds);

      Map<String, Object> result = JwtSupport.verify(token, options);
      writeJson(out, result, compact);
      return 0;
    } catch (Exception e) {
      err.println(e.getMessage());
      return 1;
    }
  }
}
