package dev.rmkr.jwtoauthcli.cli;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.util.JSONObjectUtils;
import dev.rmkr.jwtoauthcli.jwt.JwtSupport;
import dev.rmkr.jwtoauthcli.jwt.KeyGenSupport;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JwtVerifyCommandTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();
  private static final String HMAC_SECRET = "test-hmac-secret-at-least-32-bytes!!";

  @TempDir Path tmp;

  private static final class Run {
    final JwtVerifyCommand cmd = new JwtVerifyCommand();
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    final ByteArrayOutputStream err = new ByteArrayOutputStream();

    Run(Function<String, String> env) {
      cmd.out = new PrintStream(out, true, StandardCharsets.UTF_8);
      cmd.errStream = new PrintStream(err, true, StandardCharsets.UTF_8);
      cmd.envLookup = env;
    }

    int execute(String... args) {
      return new CommandLine(cmd).execute(args);
    }

    String stdout() {
      return out.toString(StandardCharsets.UTF_8);
    }

    String stderr() {
      return err.toString(StandardCharsets.UTF_8);
    }
  }

  @Test
  void jwksFileWorksEvenWhenHmacEnvIsSet() throws Exception {
    Map<String, Object> keys = KeyGenSupport.generate("ES256", "ec-1", 2048);
    @SuppressWarnings("unchecked")
    String privJson = JSONObjectUtils.toJSONString((Map<String, Object>) keys.get("jwk"));
    @SuppressWarnings("unchecked")
    String jwksJson = JSONObjectUtils.toJSONString((Map<String, Object>) keys.get("jwks"));
    Path priv = tmp.resolve("priv.json");
    Path jwks = tmp.resolve("jwks.json");
    Files.writeString(priv, privJson, StandardCharsets.UTF_8);
    Files.writeString(jwks, jwksJson, StandardCharsets.UTF_8);

    String token =
        (String) JwtSupport.sign(Map.of("jwkFile", priv.toString(), "sub", "alice")).get("token");

    Run run = new Run(name -> "JWT_OAUTH_HMAC_SECRET".equals(name) ? HMAC_SECRET : null);
    int code = run.execute(token, "--jwks-file", jwks.toString(), "--compact");

    assertEquals(0, code, () -> "stderr: " + run.stderr());
    Map<?, ?> parsed = MAPPER.readValue(run.stdout(), Map.class);
    assertEquals(Boolean.TRUE, parsed.get("valid"));
    assertEquals("ES256", parsed.get("algorithm"));
  }

  @Test
  void explicitSecretWithJwksFileStillFails() throws Exception {
    Map<String, Object> keys = KeyGenSupport.generate("ES256", "ec-2", 2048);
    @SuppressWarnings("unchecked")
    String privJson = JSONObjectUtils.toJSONString((Map<String, Object>) keys.get("jwk"));
    @SuppressWarnings("unchecked")
    String jwksJson = JSONObjectUtils.toJSONString((Map<String, Object>) keys.get("jwks"));
    Path priv = tmp.resolve("priv.json");
    Path jwks = tmp.resolve("jwks.json");
    Files.writeString(priv, privJson, StandardCharsets.UTF_8);
    Files.writeString(jwks, jwksJson, StandardCharsets.UTF_8);

    String token = (String) JwtSupport.sign(Map.of("jwkFile", priv.toString())).get("token");

    Run run = new Run(name -> null);
    int code = run.execute(token, "--secret", HMAC_SECRET, "--jwks-file", jwks.toString());

    assertEquals(1, code);
    assertTrue(run.stderr().contains("exactly one"));
  }

  @Test
  void usesHmacEnvWhenNoJwksFlagsPassed() throws Exception {
    String token =
        (String) JwtSupport.sign(Map.of("secret", HMAC_SECRET, "sub", "bob")).get("token");

    Run run = new Run(name -> "JWT_OAUTH_HMAC_SECRET".equals(name) ? HMAC_SECRET : null);
    int code = run.execute(token, "--compact");

    assertEquals(0, code, () -> "stderr: " + run.stderr());
    Map<?, ?> parsed = MAPPER.readValue(run.stdout(), Map.class);
    assertEquals(Boolean.TRUE, parsed.get("valid"));
    assertEquals("HS256", parsed.get("algorithm"));
  }
}
