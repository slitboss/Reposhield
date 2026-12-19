import type { ScanResult, ScanType, Severity, ThreatIndicator } from "./types";

interface HeuristicRule {
  id: string;
  severity: Severity;
  weight: number;
  category: string;
  title: string;
  detail: string;
  pattern: RegExp;
  remediation?: string;
}

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const BRAND_NAMES = [
  "metamask",
  "coinbase",
  "binance",
  "phantom",
  "ledger",
  "trezor",
  "uniswap",
  "opensea",
  "paypal",
  "microsoft",
  "apple",
  "github",
  "stripe",
  "google",
  "amazon",
  "netflix",
  "discord",
  "telegram",
  "dropbox",
  "okta",
];

const LURE_TOKENS = [
  "verify",
  "verification",
  "secure",
  "security",
  "wallet",
  "login",
  "signin",
  "auth",
  "recovery",
  "recover",
  "claim",
  "airdrop",
  "reward",
  "bonus",
  "support",
  "update",
  "confirm",
  "restore",
  "unlock",
  "billing",
  "account",
  "kyc",
  "connect",
  "sync",
  "validate",
];

const LEET_TYPOSQUAT_PATTERNS: Array<{ brand: string; regex: RegExp }> = [
  { brand: "PayPal", regex: /\bpaypa[1l!][a-z0-9.-]*\b/i },
  { brand: "MetaMask", regex: /\bm[3e]t[a@]m[a@]sk[a-z0-9.-]*\b/i },
  { brand: "Microsoft", regex: /\bmicr[o0]s[o0]ft[a-z0-9.-]*\b/i },
  { brand: "Coinbase", regex: /\bc[o0][i1]nb[a@]s[e3][a-z0-9.-]*\b/i },
  { brand: "Binance", regex: /\bb[i1]n[a@]nc[e3][a-z0-9.-]*\b/i },
  { brand: "GitHub", regex: /\bg[i1]thub[a-z0-9.-]*\b/i },
  { brand: "Google", regex: /\bg[o0]{2}g[1l][e3][a-z0-9.-]*\b/i },
  { brand: "Apple", regex: /\b[a@]pp[1l][e3][a-z0-9.-]*\b/i },
  { brand: "Ledger", regex: /\b[1l][e3]dg[e3]r[a-z0-9.-]*\b/i },
];

const SUSPICIOUS_TLD_REGEX =
  /\.(?:xyz|top|click|tk|ml|ga|cf|gq|zip|mov|icu|work|buzz|pw|rest|cam|monster|cfd|sbs|cyou)(?:[/?#:]|$)/i;

const OFFICIAL_SAFE_DOMAINS: ReadonlySet<string> = new Set([
  "paypal.com",
  "coinbase.com",
  "github.com",
  "google.com",
  "microsoft.com",
  "apple.com",
  "stripe.com",
  "metamask.io",
  "binance.com",
  "discord.com",
  "amazon.com",
  "netflix.com",
  "dropbox.com",
  "okta.com",
  "vercel.com",
  "devpost.com",
  "openai.com",
  "anthropic.com",
  "phantom.app",
  "ledger.com",
  "trezor.io",
  "uniswap.org",
  "opensea.io",
]);

function isOfficialSafeHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  for (const domain of OFFICIAL_SAFE_DOMAINS) {
    if (lower === domain || lower.endsWith(`.${domain}`)) return true;
  }
  return false;
}

const RULES: HeuristicRule[] = [
  // --- Exposed Secrets & Credentials ---
  {
    id: "aws-access-key",
    severity: "critical",
    weight: 42,
    category: "Exposed Secret",
    title: "AWS Access Key ID Detected",
    detail:
      "Hardcoded AWS access keys grant programmatic access to cloud infrastructure and can be abused within minutes by automated scanners.",
    pattern: /\bAKIA[0-9A-Z]{16}\b/,
    remediation:
      "Immediately deactivate and rotate the exposed AWS Access Key in IAM, then review CloudTrail logs for unauthorized API calls.",
  },
  {
    id: "aws-secret-key",
    severity: "critical",
    weight: 40,
    category: "Exposed Secret",
    title: "AWS Secret Access Key Exposed",
    detail:
      "A plaintext AWS secret access key assignment was found. Combined with an access key ID, this grants full IAM permissions assigned to the identity.",
    pattern:
      /(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key|secret_access_key)\s*[:=]\s*['"]?[A-Za-z0-9/+=]{32,48}['"]?/,
    remediation:
      "Purge the AWS secret from source control history (e.g., with git-filter-repo) and migrate secrets to a vault or runtime environment variables.",
  },
  {
    id: "openai-api-key",
    severity: "critical",
    weight: 38,
    category: "Exposed Secret",
    title: "OpenAI API Key Exposed",
    detail:
      "A plaintext OpenAI API key pattern was detected. Exposed keys allow attackers to consume API quota, incur high billing charges, or access fine-tuned models.",
    pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/,
    remediation:
      "Revoke the exposed OpenAI API key immediately in your OpenAI dashboard and issue a scoped replacement stored only in server-side env vars.",
  },
  {
    id: "anthropic-api-key",
    severity: "critical",
    weight: 38,
    category: "Exposed Secret",
    title: "Anthropic API Key Exposed",
    detail:
      "A plaintext Anthropic API key was found. Leaked AI keys can be exploited for unauthorized inference and billing abuse.",
    pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/,
    remediation:
      "Rotate the Anthropic API key in the Anthropic Console and restrict usage limits.",
  },
  {
    id: "stripe-key",
    severity: "critical",
    weight: 42,
    category: "Exposed Secret",
    title: "Stripe Secret / Restricted Key Exposed",
    detail:
      "A hardcoded Stripe API key was identified. Live keys expose customer billing data, charges, refunds, and payout operations.",
    pattern: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/,
    remediation:
      "Roll the compromised Stripe key in the Stripe Dashboard immediately and audit recent webhook and charge activity.",
  },
  {
    id: "github-token",
    severity: "critical",
    weight: 40,
    category: "Exposed Secret",
    title: "GitHub Personal Access Token Exposed",
    detail:
      "A GitHub access token pattern was found in plain text. Attackers can use this to read private repositories, push malicious code, or hijack CI/CD secrets.",
    pattern:
      /\b(?:(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/,
    remediation:
      "Revoke the GitHub token in Developer Settings, audit repository commits and workflow logs, and switch to short-lived OIDC tokens where possible.",
  },
  {
    id: "private-key",
    severity: "critical",
    weight: 45,
    category: "Exposed Secret",
    title: "Cryptographic Private Key Material",
    detail:
      "An unencrypted private key header was detected. Exposure enables impersonation, SSH host compromise, or TLS traffic interception.",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/,
    remediation:
      "Revoke the associated certificate or authorized SSH key immediately and generate a fresh key pair outside the repository.",
  },
  {
    id: "database-uri",
    severity: "high",
    weight: 30,
    category: "Exposed Secret",
    title: "Database URI with Embedded Credentials",
    detail:
      "A database connection string includes an inline username and password. Anyone reading this snippet can connect directly to the database if network-accessible.",
    pattern:
      /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:[^@\s]+@[^\s'"]+/,
    remediation:
      "Rotate the database user password, move the connection URI to encrypted secret storage, and enforce IP allowlists or TLS client auth.",
  },
  {
    id: "google-api-key",
    severity: "high",
    weight: 28,
    category: "Exposed Secret",
    title: "Google Cloud / Maps API Key Exposed",
    detail:
      "A Google API key literal was detected. Unrestricted keys can be abused for quota theft and unauthorized GCP API access.",
    pattern: /\bAIza[0-9A-Za-z\-_]{35}\b/,
    remediation:
      "Rotate the Google API key and apply strict HTTP referrer, IP, and API scope restrictions in Google Cloud Console.",
  },
  {
    id: "bearer-jwt",
    severity: "medium",
    weight: 20,
    category: "Exposed Secret",
    title: "Hardcoded JWT / Bearer Token",
    detail:
      "A JSON Web Token or static Bearer authorization header was embedded in plain text, potentially granting active session access.",
    pattern:
      /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
    remediation:
      "Invalidate active sessions tied to the leaked JWT and avoid committing authentication headers in code or logs.",
  },

  // --- Malicious Code, RCE & Obfuscation ---
  {
    id: "piped-remote-shell",
    severity: "critical",
    weight: 42,
    category: "Remote Code Execution",
    title: "Piped Remote Script Execution",
    detail:
      "Downloads content from a remote URL and pipes it directly into a shell interpreter without checksum verification or inspection.",
    pattern: /(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b/i,
    remediation:
      "Do not execute this command. Always download scripts to a file first, verify their SHA-256 checksum or GPG signature, and inspect the source.",
  },
  {
    id: "reverse-shell",
    severity: "critical",
    weight: 45,
    category: "Remote Code Execution",
    title: "Reverse Shell Pattern Detected",
    detail:
      "Attempts to establish an outbound interactive shell back to a remote host, giving an attacker full command-line control of the machine.",
    pattern:
      /(?:\/dev\/tcp\/[^\s]+|bash\s+-i\s+>&|\bnc(?:at)?\b[^\n]*(?:-e|-c)\s*(?:\/bin\/)?(?:ba)?sh\b|mkfifo\s+\/tmp\/|python[23]?\s+-c[^\n]*socket)/i,
    remediation:
      "Assume host compromise if this ever ran: isolate the machine from the network, terminate suspicious processes, and rotate all local credentials.",
  },
  {
    id: "base64-exec",
    severity: "high",
    weight: 32,
    category: "Obfuscated Payload",
    title: "Base64-Decoded Payload Execution",
    detail:
      "Decodes an obfuscated Base64 string and pipes or evaluates it directly, a common technique to hide malicious commands from human reviewers.",
    pattern:
      /(?:base64\s+(?:-d|--decode)\s*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh|echo\s+['"]?[A-Za-z0-9+/=]{24,}['"]?\s*\|\s*base64\s+(?:-d|--decode)|powershell[^\n]*-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{16,})/i,
    remediation:
      "Never run encoded payloads blindly. Decode the string offline in a safe sandbox environment without executing it to inspect its true behavior.",
  },
  {
    id: "hex-obfuscation",
    severity: "medium",
    weight: 22,
    category: "Obfuscated Payload",
    title: "Hex-Encoded String Obfuscation",
    detail:
      "Contains a long sequence of hex-escaped bytes often used to mask URLs, shell commands, or exploit payloads from static filters.",
    pattern: /\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){5,}/,
    remediation:
      "Inspect and decode the hex sequence statically in an isolated viewer before trusting the snippet.",
  },
  {
    id: "dynamic-eval",
    severity: "medium",
    weight: 20,
    category: "Code Injection",
    title: "Dynamic Code Evaluation (eval / Function)",
    detail:
      "Invokes runtime code evaluation (eval, new Function, or shell execution), which can lead to arbitrary code execution if fed untrusted input.",
    pattern:
      /(?:\beval\s*\(|\bnew\s+Function\s*\(|child_process['"]?\)?\s*\.\s*exec(?:Sync)?\s*\()/,
    remediation:
      "Replace dynamic code evaluation with strict parsing (e.g., JSON.parse) or parameterized APIs without shell interpolation.",
  },
  {
    id: "dangerous-html",
    severity: "medium",
    weight: 16,
    category: "Cross-Site Scripting",
    title: "Unsafe HTML Injection Sink",
    detail:
      "Uses dangerouslySetInnerHTML or innerHTML assignment, which can introduce XSS vulnerabilities if the rendered string is not sanitized.",
    pattern: /\b(?:dangerouslySetInnerHTML|\.innerHTML\s*=)\b/,
    remediation:
      "Sanitize untrusted markup with DOMPurify before rendering, or render structured React JSX instead.",
  },
  {
    id: "sensitive-file-exfil",
    severity: "high",
    weight: 30,
    category: "Data Exfiltration",
    title: "Sensitive File Access / Exfiltration",
    detail:
      "References high-value system files or secret stores (such as .env, SSH keys, or /etc/shadow) alongside execution or network commands.",
    pattern:
      /(?:cat|grep|tar|zip|curl|scp|base64)[^\n]*(?:\.env\b|id_rsa|id_ed25519|\/etc\/passwd|\/etc\/shadow|authorized_keys|\.aws\/credentials)/i,
    remediation:
      "Audit outbound network traffic and rotate any secrets present in .env, SSH keys, or ~/.aws/credentials immediately.",
  },
  {
    id: "persistence-destructive",
    severity: "high",
    weight: 28,
    category: "Persistence / Destructive",
    title: "Persistence Mechanism or Destructive Command",
    detail:
      "Attempts to modify scheduled jobs, SSH authorized keys, startup files, or recursively delete critical system directories.",
    pattern:
      /(?:crontab\s+-|\brm\s+-rf\s+\/(?:\s|$|\*)|>>\s*~\/\.ssh\/authorized_keys|>>\s*~\/\.(?:bashrc|zshrc|profile)|chmod\s+777\b)/i,
    remediation:
      "Inspect crontabs, shell profiles, and ~/.ssh/authorized_keys for unauthorized entries before resuming normal use.",
  },

  // --- Suspicious URLs, Phishing & Social Engineering ---
  {
    id: "ip-host-url",
    severity: "high",
    weight: 26,
    category: "Suspicious URL",
    title: "Raw IP Address Host in URL",
    detail:
      "Connects directly to a numeric IPv4 address instead of a verified domain name, a frequent indicator of ephemeral malware staging or C2 servers.",
    pattern: /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/[^\s'"]*)?/i,
    remediation:
      "Block outbound connections to unknown raw IP endpoints and verify software comes from official signed repositories.",
  },
  {
    id: "userinfo-spoof",
    severity: "high",
    weight: 28,
    category: "Phishing URL",
    title: "URL Userinfo (@) Domain Spoofing",
    detail:
      "Uses an @ symbol inside the URL authority segment to disguise the true destination host appearing after the @.",
    pattern: /https?:\/\/[^\s/@]+@[^\s/]+/i,
    remediation:
      "Check the domain strictly after the @ character and before the next / — that is the actual server you will visit.",
  },
  {
    id: "punycode-domain",
    severity: "medium",
    weight: 22,
    category: "Phishing URL",
    title: "Punycode Homograph Domain Detected",
    detail:
      "Contains an xn-- internationalized domain prefix commonly abused to imitate trusted brand names using visually identical Unicode characters.",
    pattern: /https?:\/\/[^\s/]*xn--[a-z0-9-]+/i,
    remediation:
      "Do not enter credentials on punycode lookalike domains; type the official site URL manually into your browser.",
  },
  {
    id: "seed-phrase-lure",
    severity: "critical",
    weight: 38,
    category: "Social Engineering",
    title: "Seed Phrase / Private Key Request",
    detail:
      "Explicitly asks for a wallet recovery phrase, 12/24-word seed, or private key. Legitimate wallet providers never request recovery phrases.",
    pattern:
      /\b(?:seed\s+phrase|recovery\s+phrase|secret\s+recovery|mnemonic\s+phrase|12[-\s]?word|24[-\s]?word|enter\s+your\s+private\s+key)\b/i,
    remediation:
      "Never share your 12-word or 24-word recovery phrase with any website, bot, or support agent. If entered, transfer funds to a brand-new hardware wallet immediately.",
  },
  {
    id: "urgency-lure",
    severity: "medium",
    weight: 18,
    category: "Social Engineering",
    title: "Urgent Account-Suspension Lure",
    detail:
      "Uses high-pressure deadline language designed to panic the target into clicking a malicious link or surrendering credentials without verifying.",
    pattern:
      /\b(?:within\s+(?:12|24|48)\s+hours|account\s+(?:will\s+be\s+)?(?:suspended|locked|terminated|deactivated)|wallet\s+(?:will\s+be\s+)?(?:locked|restricted|frozen)|immediately\s+verify|urgent\s+action\s+required|claim\s+(?:your\s+)?airdrop|final\s+notice)\b/i,
    remediation:
      "Verify account alerts independently by opening the official app or website directly—never act under pressure from unsolicited messages.",
  },
];

function truncateSnippet(raw: string, maxLength = 110): string {
  const cleaned = raw.replace(/\s+/g, " ").trim();
  if (cleaned.length <= maxLength) return cleaned;
  return `${cleaned.slice(0, maxLength - 3)}...`;
}

function extractUrls(input: string): string[] {
  const matches = input.match(/https?:\/\/[^\s"'<>]+/gi) ?? [];
  const cleaned = matches
    .map((url) => url.replace(/[).,;:!?]+$/, ""))
    .filter((url) => url.length > 8);
  return Array.from(new Set(cleaned));
}

function checkUrlTraits(input: string): Array<{
  indicator: ThreatIndicator;
  weight: number;
  remediation: string;
}> {
  const findings: Array<{
    indicator: ThreatIndicator;
    weight: number;
    remediation: string;
  }> = [];

  const urls = extractUrls(input);
  const seenIds = new Set<string>();

  for (const rawUrl of urls) {
    let parsed: URL | null = null;
    try {
      parsed = new URL(rawUrl);
    } catch {
      continue;
    }

    const hostname = parsed.hostname.toLowerCase();
    const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname);

    if (SUSPICIOUS_TLD_REGEX.test(hostname) && !seenIds.has("suspicious-tld")) {
      seenIds.add("suspicious-tld");
      findings.push({
        indicator: {
          severity: "high",
          category: "Suspicious URL",
          title: "High-Abuse Top-Level Domain (TLD)",
          detail: `The domain "${hostname}" uses a low-cost TLD frequently exploited for short-lived phishing kits and malware distribution.`,
          matchedSnippet: truncateSnippet(rawUrl),
        },
        weight: 24,
        remediation:
          "Double-check the domain registration and avoid submitting passwords, API tokens, or crypto signatures on unfamiliar TLDs.",
      });
    }

    if (
      !isOfficialSafeHost(hostname) &&
      /(?:^|\/)(?:wallet-?connect|recovery|seed|restore|verify|kyc|confirm-?account|webscr|signin|auth\/recovery)(?:\/|$)/i.test(
        parsed.pathname
      ) &&
      !seenIds.has("credential-harvest-path")
    ) {
      seenIds.add("credential-harvest-path");
      findings.push({
        indicator: {
          severity: "medium",
          category: "Phishing URL",
          title: "Credential-Harvesting Path Pattern",
          detail:
            "The URL path targets sensitive authentication or wallet recovery workflows often used on spoofed phishing landing pages.",
          matchedSnippet: truncateSnippet(rawUrl),
        },
        weight: 18,
        remediation:
          "Navigate directly via your own bookmarks or official app rather than clicking authentication or recovery links in messages.",
      });
    }

    if (
      parsed.protocol === "http:" &&
      !isIp &&
      /(?:login|signin|auth|verify|wallet|recovery|password|account)/i.test(
        parsed.pathname + parsed.search
      ) &&
      !seenIds.has("insecure-http-auth")
    ) {
      seenIds.add("insecure-http-auth");
      findings.push({
        indicator: {
          severity: "medium",
          category: "Suspicious URL",
          title: "Unencrypted HTTP Authentication URL",
          detail:
            "Serves a login or verification path over plaintext HTTP rather than HTTPS, exposing submitted credentials to interception.",
          matchedSnippet: truncateSnippet(rawUrl),
        },
        weight: 18,
        remediation:
          "Never submit authentication or recovery information over unencrypted http:// links.",
      });
    }

    // Check brand impersonation on non-official hosts
    const domainParts = hostname.split(".");
    const sld =
      domainParts.length >= 2 ? domainParts[domainParts.length - 2] : hostname;

    const BRAND_DISPLAY: Record<string, string> = {
      metamask: "MetaMask",
      paypal: "PayPal",
      github: "GitHub",
      opensea: "OpenSea",
    };

    for (const brand of BRAND_NAMES) {
      if (!hostname.includes(brand)) continue;
      const isOfficialRoot = sld === brand && domainParts.length <= 3;
      const hasLureToken = LURE_TOKENS.some((token) =>
        hostname.includes(token)
      );

      if (
        !isOfficialRoot &&
        (hasLureToken || hostname.includes("-")) &&
        !seenIds.has(`brand-${brand}`)
      ) {
        seenIds.add(`brand-${brand}`);
        const brandLabel =
          BRAND_DISPLAY[brand] ??
          brand.charAt(0).toUpperCase() + brand.slice(1);
        findings.push({
          indicator: {
            severity: "high",
            category: "Phishing URL",
            title: `Lookalike ${brandLabel} Impersonation Domain`,
            detail: `The host "${hostname}" embeds the "${brandLabel}" brand name alongside deceptive keywords or hyphens, strongly indicating a phishing lookalike.`,
            matchedSnippet: truncateSnippet(rawUrl),
          },
          weight: 32,
          remediation: `Do not open or sign in at "${hostname}". Access ${brandLabel} exclusively through its verified official domain or bookmark.`,
        });
        break;
      }
    }

    for (const { brand, regex } of LEET_TYPOSQUAT_PATTERNS) {
      const lowerBrand = brand.toLowerCase();
      if (
        regex.test(hostname) &&
        !hostname.includes(lowerBrand) &&
        sld !== lowerBrand &&
        !seenIds.has(`brand-${lowerBrand}`) &&
        !seenIds.has(`leet-${brand}`)
      ) {
        seenIds.add(`leet-${brand}`);
        findings.push({
          indicator: {
            severity: "high",
            category: "Phishing URL",
            title: `Typosquatted ${brand} Domain`,
            detail: `The hostname "${hostname}" substitutes lookalike characters to mimic ${brand}, a classic credential-theft technique.`,
            matchedSnippet: truncateSnippet(rawUrl),
          },
          weight: 30,
          remediation: `Report "${hostname}" as phishing and verify you are visiting the real ${brand} domain.`,
        });
        break;
      }
    }
  }

  return findings;
}

export function detectInputKind(
  input: string,
  requested: ScanType
): "url" | "code" | "message" {
  if (requested !== "auto") return requested;
  const trimmed = input.trim();

  if (/^https?:\/\/\S+$/i.test(trimmed)) {
    return "url";
  }

  const codeSignals = [
    /\b(?:import|export|const|let|var|function|return|class|interface|type)\b/,
    /(?:curl|wget|bash|sh|chmod|sudo|powershell|python[23]?|npm|pip)\s+/i,
    /[{};]|=>|\|\s*(?:ba)?sh/,
    /-----BEGIN .*PRIVATE KEY-----/,
    /(?:AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|DATABASE_URL|STRIPE_SECRET_KEY)=/,
  ];
  const codeHits = codeSignals.filter((re) => re.test(trimmed)).length;
  if (codeHits >= 2) return "code";

  if (/\b(?:dear|hello|urgent|suspended|verify your|click here|wallet|recovery phrase|invoice)\b/i.test(trimmed)) {
    return "message";
  }

  if (/https?:\/\/\S+/i.test(trimmed) && trimmed.length < 180) {
    return "url";
  }

  return codeHits === 1 ? "code" : "message";
}

function getVerdict(score: number): string {
  if (score <= 25) return "SAFE";
  if (score <= 65) return "SUSPICIOUS";
  if (score <= 84) return "HIGH RISK";
  return "CRITICAL THREAT";
}

function buildDetectedType(
  kind: "url" | "code" | "message",
  indicators: ThreatIndicator[],
  input: string
): string {
  if (indicators.length === 0) {
    if (/\bReact\b|className=|useState|export\s+(?:default\s+)?function/i.test(input)) {
      return "Clean TypeScript / React Component";
    }
    if (kind === "url") return "Clean Web URL";
    if (kind === "code") return "Clean Code Snippet";
    return "Benign Text / Message";
  }

  const categories = new Set(indicators.map((i) => i.category));
  const labels: string[] = [];

  if (categories.has("Remote Code Execution") && categories.has("Obfuscated Payload")) {
    labels.push("Obfuscated Shell Script");
  } else if (categories.has("Remote Code Execution")) {
    labels.push("Malicious Shell Script");
  } else if (categories.has("Obfuscated Payload")) {
    labels.push("Obfuscated Payload");
  } else if (categories.has("Code Injection")) {
    labels.push("Unsafe Code Pattern");
  }

  if (categories.has("Exposed Secret")) {
    labels.push(labels.length > 0 ? "Leaked Secret" : "Exposed Credentials & Secrets");
  }

  if (categories.has("Phishing URL") || categories.has("Social Engineering")) {
    labels.push("Credential Phishing Lure");
  } else if (categories.has("Suspicious URL") && labels.length === 0) {
    labels.push("Suspicious URL");
  }

  if (categories.has("Data Exfiltration") && labels.length < 2) {
    labels.push("Data Exfiltration");
  }

  if (labels.length === 0) {
    return kind === "url"
      ? "Suspicious Link"
      : kind === "code"
      ? "Suspicious Code Snippet"
      : "Suspicious Message";
  }

  return labels.slice(0, 2).join(" + ");
}

function buildSummary(
  score: number,
  verdict: string,
  detectedType: string,
  indicators: ThreatIndicator[]
): string {
  if (indicators.length === 0) {
    return `Static heuristic inspection classified this input as a ${detectedType} with no exposed credentials, obfuscated execution chains, or phishing signatures detected. It appears safe to review or use, though standard dependency auditing and least-privilege practices always apply.`;
  }

  const topCategories = Array.from(new Set(indicators.map((i) => i.category)))
    .slice(0, 3)
    .join(", ");
  const countLabel = `${indicators.length} security indicator${
    indicators.length === 1 ? "" : "s"
  }`;

  if (score >= 85) {
    return `RepoShield flagged ${countLabel} spanning ${topCategories}, classifying this payload as ${verdict} (${detectedType}). Executing this snippet, trusting these credentials, or interacting with the embedded link could lead to immediate system compromise, credential theft, or financial loss.`;
  }

  if (score >= 66) {
    return `Analysis uncovered ${countLabel} across ${topCategories}, indicating a high-risk ${detectedType.toLowerCase()}. Proceeding without verification or remediation exposes your environment or accounts to credential harvesting or unauthorized access.`;
  }

  return `Detected ${countLabel} related to ${topCategories}, placing this input in the ${verdict.toLowerCase()} range. Carefully inspect the highlighted lines and confirm provenance before running, deploying, or clicking any embedded references.`;
}

export function runHeuristicScan(
  input: string,
  scanType: ScanType = "auto"
): ScanResult {
  const startedAt = Date.now();
  const kind = detectInputKind(input, scanType);
  const indicators: ThreatIndicator[] = [];
  const remediationSet = new Set<string>();
  let totalWeight = 0;

  for (const rule of RULES) {
    const match = input.match(rule.pattern);
    if (!match) continue;

    indicators.push({
      severity: rule.severity,
      category: rule.category,
      title: rule.title,
      detail: rule.detail,
      matchedSnippet: truncateSnippet(match[0]),
    });

    totalWeight += rule.weight;
    if (rule.remediation) remediationSet.add(rule.remediation);
  }

  const urlFindings = checkUrlTraits(input);
  for (const finding of urlFindings) {
    indicators.push(finding.indicator);
    totalWeight += finding.weight;
    remediationSet.add(finding.remediation);
  }

  // Sort indicators most-severe first
  indicators.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);

  const hasCritical = indicators.some((i) => i.severity === "critical");
  const hasHigh = indicators.some((i) => i.severity === "high");

  let riskScore: number;
  if (indicators.length === 0) {
    riskScore = 4;
  } else {
    // Smooth saturation curve so multiple high/critical findings push cleanly to 88-99
    riskScore = Math.min(99, Math.round(100 * (1 - Math.exp(-totalWeight / 38))));
    if (hasCritical && riskScore < 72) riskScore = 72;
    if (hasCritical && indicators.length >= 2 && riskScore < 86) riskScore = 86;
    if (hasHigh && riskScore < 42) riskScore = 42;
  }

  const verdict = getVerdict(riskScore);
  const detectedType = buildDetectedType(kind, indicators, input);
  const summary = buildSummary(riskScore, verdict, detectedType, indicators);

  const remediation =
    indicators.length === 0
      ? [
          "No immediate action required — zero malicious signatures or secret leaks were detected.",
          "Continue running automated secret scanning and dependency audits inside CI/CD before merging.",
          "Follow least-privilege principles for runtime environment variables and API permissions.",
        ]
      : Array.from(remediationSet).slice(0, 6);

  return {
    riskScore,
    verdict,
    detectedType,
    summary,
    indicators,
    remediation,
    isDemoFallback: true,
    analysisEngine: "Heuristic Engine (Demo Fallback)",
    scanDurationMs: Math.max(1, Date.now() - startedAt),
  };
}
