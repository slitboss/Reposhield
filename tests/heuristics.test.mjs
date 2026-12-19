import test from "node:test";
import assert from "node:assert/strict";
import { runHeuristicScan } from "../src/lib/heuristics.ts";
import { SAMPLE_PRESETS } from "../src/lib/samples.ts";

test("all 4 sample presets return expected scores and verdicts", () => {
  const byId = Object.fromEntries(
    SAMPLE_PRESETS.map((p) => [p.id, runHeuristicScan(p.payload, p.scanType)])
  );

  assert.ok(byId["malicious-install-script"].riskScore >= 85);
  assert.equal(byId["malicious-install-script"].verdict, "CRITICAL THREAT");
  assert.equal(byId["malicious-install-script"].indicators.length, 5);

  assert.ok(byId["leaked-cloud-keys"].riskScore >= 85);
  assert.equal(byId["leaked-cloud-keys"].verdict, "CRITICAL THREAT");
  assert.equal(byId["leaked-cloud-keys"].indicators.length, 4);

  assert.ok(byId["crypto-phishing-url"].riskScore >= 85);
  assert.equal(byId["crypto-phishing-url"].verdict, "CRITICAL THREAT");
  assert.equal(byId["crypto-phishing-url"].indicators.length, 5);

  assert.ok(byId["clean-react-component"].riskScore <= 25);
  assert.equal(byId["clean-react-component"].verdict, "SAFE");
  assert.equal(byId["clean-react-component"].indicators.length, 0);
});

test("regression: official login/signin URLs are not flagged as phishing", () => {
  const safeUrls = [
    "https://www.paypal.com/signin",
    "https://www.coinbase.com/signin",
    "https://github.com/login",
    "https://accounts.google.com/signin",
    "https://dashboard.stripe.com/login",
    "https://metamask.io/download/",
    "https://github.com/slitboss/Reposhield",
  ];

  for (const url of safeUrls) {
    const res = runHeuristicScan(url, "url");
    assert.ok(
      res.riskScore <= 25 && res.verdict === "SAFE" && res.indicators.length === 0,
      `Expected SAFE for ${url}, got ${res.riskScore} ${res.verdict}: ${res.indicators
        .map((i) => i.title)
        .join(", ")}`
    );
  }
});

test("regression: trailing punctuation on URLs does not hide credential-harvesting paths", () => {
  const res = runHeuristicScan(
    "Check this link (https://metamask-verify.xyz/recovery).",
    "auto"
  );
  const titles = res.indicators.map((i) => i.title);
  assert.ok(res.riskScore >= 75);
  assert.ok(titles.includes("Credential-Harvesting Path Pattern"));
  assert.ok(titles.includes("High-Abuse Top-Level Domain (TLD)"));
  assert.ok(titles.includes("Lookalike MetaMask Impersonation Domain"));
});

test("detects typosquats, @ spoofing, punycode, raw IPs, secrets, obfuscation, and eval", () => {
  assert.ok(runHeuristicScan("https://paypa1-secure-verify.xyz/login", "auto").riskScore >= 66);
  assert.ok(runHeuristicScan("https://github.com@evil-login.xyz/auth", "url").riskScore >= 66);
  assert.ok(runHeuristicScan("https://xn--pypal-4ve.com/signin", "url").riskScore >= 40);
  assert.ok(runHeuristicScan("http://45.33.32.156:9001/dropper.sh", "url").riskScore >= 40);

  const stripe = ["sk", "live", "51NxExample1234567890abcd"].join("_");
  assert.ok(runHeuristicScan(`STRIPE_KEY=${stripe}`, "code").riskScore >= 70);

  const ghp = ["ghp", "1234567890abcdef1234567890abcdef1234"].join("_");
  assert.ok(runHeuristicScan(`TOKEN=${ghp}`, "code").riskScore >= 70);

  assert.ok(
    runHeuristicScan("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=", "code")
      .riskScore >= 70
  );
  assert.ok(
    runHeuristicScan(
      "powershell -NoP -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAA9AE4AZQB3AC0ATwBiAGoAZQBjAHQA",
      "code"
    ).riskScore >= 40
  );
  assert.ok(
    runHeuristicScan(
      'const s = "\\x68\\x74\\x74\\x70\\x3a\\x2f\\x2f\\x65\\x76\\x69\\x6c"; eval(s);',
      "code"
    ).riskScore >= 45
  );
});

test("8,000-char payload runs quickly without ReDoS", () => {
  const input =
    "a".repeat(4000) + " https://" + "sub.".repeat(50) + "example.com/" + "x".repeat(3500);
  const t0 = performance.now();
  const res = runHeuristicScan(input, "auto");
  const elapsedMs = performance.now() - t0;
  assert.equal(res.verdict, "SAFE");
  assert.ok(elapsedMs < 50, `Expected < 50ms, took ${elapsedMs.toFixed(2)}ms`);
});
