/**
 * S1 hook regression shapes shared by the S1 hook tests
 * (tests/logRedactionHookS1.test.ts) and the shipped-mask tests that score
 * the same shapes on the complete hook mask() (main's layers kept).
 * Moved here unchanged from tests/logRedactionHookS1.test.ts.
 */

export type Case = { id: string; input: string; secrets: string[]; preserve: string[] };
export const REGRESSION_CASES: Case[] = [
  {
    id: "curl-attached-short-user",
    input: "curl -uadmin:HEADZZ9 https://example.invalid KEEP_CURL",
    secrets: ["HEADZZ9"],
    preserve: ["https://example.invalid", "KEEP_CURL"]
  },
  {
    id: "curl-clustered-short-user",
    input: "curl -su admin:HEADZZ9 https://example.invalid KEEP_CURL",
    secrets: ["HEADZZ9"],
    preserve: ["https://example.invalid", "KEEP_CURL"]
  },
  {
    id: "curl-attached-quoted-short-user",
    input: "curl -uadmin:'HEADZZ9 TAILZZ9' https://example.invalid KEEP_CURL",
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["https://example.invalid", "KEEP_CURL"]
  },
  {
    id: "curl-clustered-attached-user",
    input: "curl -suadmin:'HEADZZ9 TAILZZ9' https://example.invalid KEEP_CURL",
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["https://example.invalid", "KEEP_CURL"]
  },
  {
    id: "quoted-empty-label-before-command",
    input: "echo 'passwd: ' \"passphrase: \"; gpg --passphrase \"FKa'FKb\"; gpg --passphrase '$FKc'",
    secrets: ["FKa", "FKb", "FKc"],
    preserve: ["echo", "gpg"]
  },
  {
    id: "env-glued-unquoted-tail",
    input: 'PASSWORD="HEADZZ9"TAILZZ9 KEEP_S1_ENV',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["PASSWORD=", "KEEP_S1_ENV"]
  },
  {
    id: "env-adjacent-single-quotes",
    input: "PASSWORD='HEADZZ9''TAILZZ9' KEEP_S1_ENV_SQ",
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["PASSWORD=", "KEEP_S1_ENV_SQ"]
  },
  {
    id: "passphrase-adjacent-mixed-quotes",
    input: "gpg --passphrase \"HEADZZ9\"'TAILZZ9' KEEP_S1_ADJ",
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["gpg", "KEEP_S1_ADJ"]
  },
  {
    id: "mysql-glued-quoted-tail",
    input: "mysql -p'HEADZZ9'TAILZZ9 db KEEP_S1_MYSQL",
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["mysql", "db", "KEEP_S1_MYSQL"]
  },
  {
    id: "mysql-mixed-quoted-tail",
    input: 'mysql -pHEADZZ9"TAILZZ9" db KEEP_S1_MYSQL_DQ',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["mysql", "db", "KEEP_S1_MYSQL_DQ"]
  },
  {
    id: "passphrase-glued-command-substitution",
    input: "gpg --passphrase HEADZZ9$(printf TAILZZ9) KEEP_S1_SUB",
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["gpg", "KEEP_S1_SUB"]
  },
  {
    id: "redis-glued-command-substitution",
    input: "redis-cli -a HEADZZ9$(printf TAILZZ9) ping KEEP_S1_REDIS_SUB",
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["redis-cli", "ping", "KEEP_S1_REDIS_SUB"]
  },
  {
    id: "curl-glued-backtick-substitution",
    input: "curl -u user:HEADZZ9`printf TAILZZ9` https://example.test/ KEEP_S1_CURL_SUB",
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["curl", "user:", "https://example.test/", "KEEP_S1_CURL_SUB"]
  },
  {
    id: "unclosed-html-password-attribute",
    input: '<password first="HEADZZ9" second="TAILZZ9> KEEP_S1_HTML',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["KEEP_S1_HTML"]
  },
  {
    id: "overlapping-passphrase-keyword",
    input: 'gpg --passphrase "HEADZZ9 token: TAILZZ9" KEEP_S1_OVERLAP',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["gpg", "KEEP_S1_OVERLAP"]
  },
  {
    id: "overlapping-passphrase-escaped-quote",
    input: 'gpg --passphrase "HEADZZ9 key: \\" TAILZZ9" KEEP_S1_ESC',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["gpg", "KEEP_S1_ESC"]
  },
  {
    id: "xml-client-command",
    input: "<command>mysql -pHEADZZ9 db</command> KEEP_S1_XML",
    secrets: ["HEADZZ9"],
    preserve: ["KEEP_S1_XML"]
  },
  {
    id: "xml-redis-command",
    input: '<command>redis-cli -a "HEADZZ9 TAILZZ9" ping</command> KEEP_S1_XML_REDIS',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["KEEP_S1_XML_REDIS"]
  },
  {
    id: "url-keyword-password",
    input: "https://user:password=HEADZZ9@host/path KEEP_S1_URL",
    secrets: ["HEADZZ9"],
    preserve: ["https://user:", "@host/path", "KEEP_S1_URL"]
  },
  {
    id: "redis-client-valued-credential",
    input: "redis-cli -a mysql ping KEEP_S1_VALUE",
    secrets: ["mysql"],
    preserve: ["redis-cli", "ping", "KEEP_S1_VALUE"]
  },
  {
    id: "redis-client-valued-long-credential",
    input: "redis-cli --pass curl ping KEEP_S1_VALUE_LONG",
    secrets: ["curl"],
    preserve: ["redis-cli", "ping", "KEEP_S1_VALUE_LONG"]
  },
  {
    id: "absolute-path-client",
    input: "/usr/bin/mysql -pHEADZZ9 db KEEP_S1_PATH",
    secrets: ["HEADZZ9"],
    preserve: ["/usr/bin/mysql", "db", "KEEP_S1_PATH"]
  },
  {
    id: "grouped-client",
    input: "(mysql -pHEADZZ9 db) KEEP_S1_GROUP",
    secrets: ["HEADZZ9"],
    preserve: ["mysql", "db", "KEEP_S1_GROUP"]
  },
  {
    id: "brace-grouped-client",
    input: "{ mysql -pHEADZZ9 db; } KEEP_S1_BRACE",
    secrets: ["HEADZZ9"],
    preserve: ["mysql", "db", "KEEP_S1_BRACE"]
  },
  {
    id: "nested-shell-client",
    input: "bash -c 'mysql -pHEADZZ9 db' KEEP_S1_NESTED",
    secrets: ["HEADZZ9"],
    preserve: ["bash", "db", "KEEP_S1_NESTED"]
  },
  {
    id: "separate-client-contexts",
    input: "mysql -pHEADZZ9 db && redis-cli -a TAILZZ9 ping KEEP_S1_CONTEXT",
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["mysql", "db", "redis-cli", "ping", "KEEP_S1_CONTEXT"]
  },
  {
    id: "credential-and-quoted-sql",
    input: "mysql -pHEADZZ9 -e 'SELECT -price FROM items' db KEEP_S1_SQL",
    secrets: ["HEADZZ9"],
    preserve: ["mysql", "SELECT", "-price", "FROM", "items", "db", "KEEP_S1_SQL"]
  },
  {
    id: "curl-then-sort-context",
    input: "curl -u user:HEADZZ9 https://example.test/; sort -u source:dest KEEP_S1_SORT",
    secrets: ["HEADZZ9"],
    preserve: ["curl", "https://example.test/", "sort -u source:dest", "KEEP_S1_SORT"]
  }
];

// Braces are literal/glued parts of a shell credential word, including when
// they do not form a balanced parameter expansion.
for (const [client, prefix] of [
  ["mysql", "mysql -p"],
  ["redis", "redis-cli -a "],
  ["curl", "curl -u user:"]
]) {
  for (const [kind, value] of [
    ["literal-opening", "HEADZZ9{TAILZZ9"],
    ["literal-closing", "HEADZZ9}TAILZZ9"],
    ["parameter", "HEADZZ9${VAR}TAILZZ9"]
  ])
    REGRESSION_CASES.push({
      id: `${client}-${kind}-brace`,
      input: `${prefix}${value} KEEP_S1_BRACE`,
      secrets: ["HEADZZ9", "TAILZZ9"],
      preserve: ["KEEP_S1_BRACE"]
    });
}
REGRESSION_CASES.push(
  {
    id: "review-r4419430597-double-quoted-substitution",
    input: 'echo "$(mysql -pHEADZZ9 db)" KEEP_S1_SUB',
    secrets: ["HEADZZ9"],
    preserve: ["db", "KEEP_S1_SUB"]
  },
  {
    id: "review-r4419430597-nested-double-quotes",
    input: 'echo "$(mysql -p"HEADZZ9 TAILZZ9" db)" KEEP_S1_SUB',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["db", "KEEP_S1_SUB"]
  },
  {
    id: "review-r4419430597-redis",
    input: 'echo "$(redis-cli -a "HEADZZ9 TAILZZ9" ping)" KEEP_S1_SUB',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["ping", "KEEP_S1_SUB"]
  },
  {
    id: "review-r4419430597-curl",
    input: 'echo "$(curl -u "user:HEADZZ9 TAILZZ9" https://host/)" KEEP_S1_SUB',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["https://host/", "KEEP_S1_SUB"]
  },
  {
    id: "review-r4419430602-literal-single-quote-backslash",
    input: "mysql -e 'a\\' -pHEADZZ9 'public' KEEP_S1_SQL",
    secrets: ["HEADZZ9"],
    preserve: ["public", "KEEP_S1_SQL"]
  }
);

REGRESSION_CASES.push(
  {
    id: "multiline-html-passphrase-attribute",
    input: '<input value="HEADZZ9"\n type="password" data-passphrase="PUBLICZZ9"> KEEP_S1_HTML',
    secrets: ["HEADZZ9"],
    preserve: ["KEEP_S1_HTML"]
  },
  {
    id: "multiline-html-self-close",
    input: '<input value="HEADZZ9"\n type="password" data-passphrase="PUBLICZZ9"/> KEEP_S1_HTML',
    secrets: ["HEADZZ9"],
    preserve: ["KEEP_S1_HTML"]
  },
  {
    id: "env-glued-comma",
    input: 'PASSWORD="HEADZZ9",TAILZZ9 KEEP_S1_ENV',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["KEEP_S1_ENV"]
  },
  {
    id: "env-glued-brace",
    input: 'PASSWORD="HEADZZ9"}TAILZZ9 KEEP_S1_ENV',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["KEEP_S1_ENV"]
  },
  {
    id: "html-later-passphrase",
    input: '<input value="HEADZZ9" type="password" data-passphrase="PUBLICZZ9"> KEEP_S1_HTML',
    secrets: ["HEADZZ9"],
    preserve: ["KEEP_S1_HTML"]
  }
);

// #249 A: a parenthesized tail glued to a closed quoted value (corpus A-X7).
// The pre-S1 hooks hide the whole value; S1 must not leave the tail readable.
// Declared secrets are the words main's hooks hide (both copies, measured at
// main cd66e8e9). A word after a space inside the parentheses is readable on
// main too, so it is not declared here; public controls must survive.
export const AX7_SHAPE_CASES: Case[] = [
  {
    id: "paren-tail-single-quoted",
    input: "password='HEADZZ9'(TAILZZ9) KEEP_AX7_SQ",
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["KEEP_AX7_SQ"]
  },
  {
    id: "paren-tail-double-quoted",
    input: 'password="HEADZZ9"(TAILZZ9) KEEP_AX7_DQ',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["KEEP_AX7_DQ"]
  },
  {
    id: "paren-tail-space-in-parens",
    input: "password='HEADZZ9'(TAILZZ9 MIDZZ9) KEEP_AX7_SP",
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["KEEP_AX7_SP"]
  },
  {
    id: "paren-tail-next-secret-label",
    input: "password='HEADZZ9'(TAILZZ9) token: NEXTZZ9 KEEP_AX7_NEXT",
    secrets: ["HEADZZ9", "TAILZZ9", "NEXTZZ9"],
    preserve: ["KEEP_AX7_NEXT"]
  },
  {
    id: "paren-tail-next-public-command",
    input: "password='HEADZZ9'(TAILZZ9); echo KEEP_AX7_CMD",
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["echo", "KEEP_AX7_CMD"]
  },
  {
    id: "paren-tail-then-substitution",
    input: "password='HEADZZ9'(TAILZZ9) && echo \"$(printf KEEP_AX7_SUB)\"",
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["KEEP_AX7_SUB"]
  },
  {
    id: "paren-tail-quote-concat",
    input: "password='HEADZZ9''MIDZZ9'(TAILZZ9) KEEP_AX7_CAT",
    secrets: ["HEADZZ9", "MIDZZ9", "TAILZZ9"],
    preserve: ["KEEP_AX7_CAT"]
  }
];

// Measured on both complete masks at immutable 6fb1a228a0bb66a41c8241517013c8a53556ef21:
// every declared secret word below was already readable. These noncanonical
// JSON argv/escaped-JSON shapes have no masking guarantee in S1. Keep public
// controls; improvements may mask any of the words.
export const LEGACY_RESIDUE_CASES: Case[] = [
  {
    id: "json-client-escaped-credential",
    input: '{"command": "mysql -p\\"HEADZZ9 TAILZZ9\\" db"} KEEP_S1_JSON',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["KEEP_S1_JSON"]
  },
  {
    id: "json-client-array",
    input: '["mysql", "-pHEADZZ9", "db"] KEEP_S1_ARRAY',
    secrets: ["HEADZZ9"],
    preserve: ["KEEP_S1_ARRAY"]
  },
  {
    id: "json-redis-array",
    input: '["redis-cli", "-a", "HEADZZ9", "ping"] KEEP_S1_REDIS_ARRAY',
    secrets: ["HEADZZ9"],
    preserve: ["KEEP_S1_REDIS_ARRAY"]
  }
];

// Once a residue above, now masked by main's mask() (#385 masks an unclosed value
// to the end of the line). Its public word is masked with the secrets: mask()
// errs toward masking, and that over-masking is accepted. Only the secrets are
// pinned here, so the public word may be kept again later.
export const ACCEPTED_OVERMASK_CASES: Case[] = [
  {
    id: "unclosed-html-input-attribute",
    input: '<input type="password" value="HEADZZ9 TAILZZ9> KEEP_S1_INPUT',
    secrets: ["HEADZZ9", "TAILZZ9"],
    preserve: ["KEEP_S1_INPUT"]
  }
];
