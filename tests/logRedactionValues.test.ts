import { describe, expect, it } from "vitest";

import { redactFragment } from "../packages/log-redaction/src/core.mjs";

type Case = readonly [
  name: string,
  kinds: "command" | "text" | "both",
  input: string,
  secrets: readonly string[],
  preserve: readonly string[]
];

function check(cases: readonly Case[]) {
  for (const [name, kinds, text, secrets, preserve] of cases) {
    for (const kind of kinds === "both" ? ["command", "text"] : [kinds]) {
      if (secrets.length) {
        it(`${name} ${kind} value`, () => {
          const result = redactFragment({ text, kind });
          expect(result.status).toBe("ok");
          for (const secret of secrets) expect(result.text).not.toContain(secret);
        });
      }
      if (preserve.length) {
        it(`${name} ${kind} keep`, () => {
          const result = redactFragment({ text, kind });
          expect(result.status).toBe("ok");
          for (const word of preserve) expect(result.text.split(word)).toHaveLength(text.split(word).length);
        });
      }
    }
  }
}

describe("label values and following words", () => {
  const cases: readonly Case[] = [
    ["271-01", "text", '{"Authorization":"Basic ","user":"KEEP271"}', [], ["KEEP271"]],
    ["271-02", "command", 'Authorization: "Basic ",D271A:x KEEP271', ["D271A"], ["KEEP271"]],
    ["271-03", "command", 'Authorization: "Basic ",D271A=x KEEP271', ["D271A"], ["KEEP271"]],
    ["271-04", "command", 'Authorization: "Basic "}D271A: KEEP271', ["D271A"], ["KEEP271"]],
    ["271-05", "command", 'Authorization: "Basic ","D271A"= KEEP271', ["D271A"], ["KEEP271"]],
    ["271-06", "command", 'Authorization: "Bearer D271A",D271B:x KEEP271', ["D271A", "D271B"], ["KEEP271"]],
    ["271-07", "command", 'Authorization= "Bearer D271A",D271B=x KEEP271', ["D271A", "D271B"], ["KEEP271"]],
    [
      "271-07b",
      "command",
      'Authorization: "Bearer D271A","D271B D271C" KEEP271',
      ["D271A", "D271B", "D271C"],
      ["KEEP271"]
    ],
    ["274-04a", "both", '"password": "D274A" KEEP274', ["D274A"], ["KEEP274"]],
    ["274-04b", "both", '"password"="D274A" KEEP274', ["D274A"], ["KEEP274"]],
    ["274-04c", "both", '"password" "D274A" KEEP274', ["D274A"], ["KEEP274"]],
    ["278-01", "command", "password: a,secret_key=', D278A' KEEP278", ["D278A"], ["KEEP278"]],
    ["278-02", "command", "password: a;secret_key=', D278A' KEEP278", ["D278A"], ["KEEP278"]],
    ["278-03", "command", "password: a&secret_key=', D278A' KEEP278", ["D278A"], ["KEEP278"]],
    ["291-04a", "both", '<password first="D291A">\n</password> KEEP291', ["D291A"], ["KEEP291"]],
    ["291-04b", "both", '<password first="D291A"><value>x</value></password> KEEP291', ["D291A"], ["KEEP291"]],
    ["291-04c", "both", '<password first="D291A"> KEEP291', ["D291A"], ["KEEP291"]],
    ["291-05", "both", '<password first="D291A" second="D291B">x</password> KEEP291', ["D291A", "D291B"], ["KEEP291"]]
  ];
  check(cases);
});

describe("quoted values in lists", () => {
  const cases: readonly Case[] = [
    ["278-01", "text", "password: a,secret_key=', D278A' KEEP278", ["D278A"], ["KEEP278"]],
    ["278-02", "text", "password: a;secret_key=', D278A' KEEP278", ["D278A"], ["KEEP278"]],
    ["278-03", "text", "password: a&secret_key=', D278A' KEEP278", ["D278A"], ["KEEP278"]]
  ];
  check(cases);
});

describe("list separators and label forms", () => {
  const cases: readonly Case[] = [
    ...[
      ["password", "client_key"],
      ["token", "api_key"],
      ["passphrase", "session-key"]
    ].flatMap(([outer, inner]) =>
      [",", ";", "&"].flatMap((separator) =>
        ["'", '"'].flatMap((quote) =>
          [",", ";", "&"].map((first): Case => [
            `list ${outer} ${separator} ${quote} ${first}`,
            "both",
            `${outer}: D278A${separator}${inner}=${quote}${first} D278B${quote} KEEP278`,
            ["D278A", "D278B"],
            ["KEEP278"]
          ])
        )
      )
    ),
    [
      "list assignment 1",
      "both",
      "passwd=D278A&client_secret='; D278B D278C' KEEP278",
      ["D278A", "D278B", "D278C"],
      ["KEEP278"]
    ],
    [
      "list assignment 2",
      "both",
      'passwd=D278A;session_key="& D278B D278C" KEEP278',
      ["D278A", "D278B", "D278C"],
      ["KEEP278"]
    ],
    [
      "list assignment 3",
      "both",
      "passwd=D278A,access_token=', D278B D278C' KEEP278",
      ["D278A", "D278B", "D278C"],
      ["KEEP278"]
    ],
    [
      "list before line break",
      "both",
      "password: D278A,client_key=', D278B'\nKEEP278",
      ["D278A", "D278B"],
      ["KEEP278"]
    ],
    [
      "several delimiters in quotes",
      "both",
      "token: D278A,client_key=',;& D278B' KEEP278",
      ["D278A", "D278B"],
      ["KEEP278"]
    ],
    ["long 0 plain", "both", "prepassword=D278A KEEP278", ["D278A"], ["KEEP278"]],
    ["long 0 quoted", "both", '"prepassword" "D278A" KEEP278', ["D278A"], ["KEEP278"]]
  ];
  check(cases);
});

describe("authorization values", () => {
  const cases: readonly Case[] = [
    ["271-01", "command", '{"Authorization":"Basic ","user":"KEEP271"}', [], ["KEEP271"]],
    ["271-02", "text", 'Authorization: "Basic ",D271A:x KEEP271', ["D271A"], ["KEEP271"]],
    ["271-03", "text", 'Authorization: "Basic ",D271A=x KEEP271', ["D271A"], ["KEEP271"]],
    ["271-04", "text", 'Authorization: "Basic "}D271A: KEEP271', ["D271A"], ["KEEP271"]],
    ["271-05", "text", 'Authorization: "Basic ","D271A"= KEEP271', ["D271A"], ["KEEP271"]],
    ["271-06", "text", 'Authorization: "Bearer D271A",D271B:x KEEP271', ["D271A", "D271B"], ["KEEP271"]],
    ["271-07", "text", 'Authorization= "Bearer D271A",D271B=x KEEP271', ["D271A", "D271B"], ["KEEP271"]]
  ];
  check(cases);
});

describe("authorization fields and joins", () => {
  const cases: readonly Case[] = [
    ...["Basic", "Bearer", "Digest", "Token"].flatMap((scheme) =>
      ["", "D271A"].flatMap((content, index): Case[] => {
        const secrets = content ? [content] : [];
        return [
          [
            `JSON ${scheme} ${index}`,
            "both",
            `{"Authorization":"${scheme} ${content}","user":"KEEP271"}`,
            secrets,
            ["KEEP271"]
          ],
          [
            `spaced JSON ${scheme} ${index}`,
            "both",
            `{ "authorization" : "${scheme} ${content}","user" : "KEEP271" }`,
            secrets,
            ["KEEP271"]
          ]
        ];
      })
    ),
    ...["'", '"'].flatMap((quote) =>
      [":", "="].flatMap((separator): Case[] => [
        ...[",D271B:x", "}D271B:", ',"D271B"='].map((tail, index): Case => [
          `header ${quote} ${separator} ${index}`,
          "both",
          `Authorization${separator} ${quote}Bearer D271A${quote}${tail} KEEP271`,
          ["D271A", "D271B"],
          ["KEEP271"]
        ]),
        [
          `header line ${quote} ${separator}`,
          "both",
          `authorization${separator} ${quote}Basic ${quote},D271B=x\nKEEP271`,
          ["D271B"],
          ["KEEP271"]
        ]
      ])
    ),
    ["joined header", "both", 'Authorization: "Bearer D271A"D271B KEEP271', ["D271A", "D271B"], ["KEEP271"]],
    [
      "header before another label",
      "both",
      'Authorization: "Basic D271A",token=D271B KEEP271',
      ["D271A", "D271B"],
      ["KEEP271"]
    ],
    ["long 0 plain", "both", "preauthorization=D271A KEEP271", ["D271A"], ["KEEP271"]],
    ["long 0 quoted", "both", '"preauthorization" "D271A" KEEP271', ["D271A"], ["KEEP271"]],
    ["long 0 json", "text", '{"preauthorization":"Basic D271A","user":"KEEP271"}', ["D271A"], ["KEEP271"]]
  ];
  check(cases);
});

describe("element attributes", () => {
  const cases: readonly Case[] = [
    ["291-01", "both", '<password first="D291A" second="D291B">\n</password> KEEP291', ["D291A", "D291B"], ["KEEP291"]],
    [
      "291-02",
      "both",
      '<password first="D291A" second="D291B"><value>x</value></password> KEEP291',
      ["D291A", "D291B"],
      ["KEEP291"]
    ],
    ["291-03", "both", '<password first="D291A" second="D291B"> KEEP291', ["D291A", "D291B"], ["KEEP291"]],
    ["bare word", "both", '<token D291A a="D291B" b="D291C"> KEEP291', ["D291A", "D291B", "D291C"], ["KEEP291"]],
    ["quoted word", "both", '<password "D291A" a="D291B" b="D291C"> KEEP291', ["D291A", "D291B", "D291C"], ["KEEP291"]],
    [
      "escaped quotes",
      "both",
      '<password a="x\\"D291A\\"D291B" b="D291C">x</password> KEEP291',
      ["D291A", "D291B", "D291C"],
      ["KEEP291"]
    ],
    ["empty quotes", "both", '<password a=""D291A b="D291C"> KEEP291', ["D291A", "D291C"], ["KEEP291"]],
    [
      "inside a quoted message",
      "both",
      'log "<password a=D291A b=D291B>" KEEP291A KEEP291B',
      ["D291A", "D291B"],
      ["KEEP291A", "KEEP291B"]
    ],
    [
      "child inside a quoted message",
      "both",
      'log "<password a=D291A b=D291B><i>" KEEP291',
      ["D291A", "D291B"],
      ["KEEP291"]
    ],
    [
      "inside a JSON string",
      "both",
      '{"note":"<password a=D291A b=D291B>","user":"KEEP291"}',
      ["D291A", "D291B"],
      ["KEEP291"]
    ],
    [
      "apostrophe in the content",
      "both",
      "<password a=D291A b=D291B>'D291C</password> KEEP291A KEEP291B",
      ["D291A", "D291B", "D291C"],
      ["KEEP291A", "KEEP291B"]
    ]
  ];
  check(cases);
});

describe("label forms and element contents", () => {
  const cases: readonly Case[] = [
    ...["token", "key", "secret", "passwd", "passphrase", "pat", "authorization", "bearer"].map((label): Case => [
      `X4-${label}`,
      "both",
      `<${label} a="D291A" b="D291B"> KEEP291`,
      ["D291A", "D291B"],
      ["KEEP291"]
    ]),
    ["X1", "both", '<password a="D291A>" b="D291B"> KEEP291', ["D291A", "D291B"], ["KEEP291"]],
    ["X3", "both", '<PASSWORD a="D291A" b="D291B"> KEEP291', ["D291A", "D291B"], ["KEEP291"]],
    ["X6", "both", '<password a="D291A"\tb="D291B"> KEEP291', ["D291A", "D291B"], ["KEEP291"]],
    ["X7", "both", '<password a="D291A" b="D291B"/> KEEP291', ["D291A", "D291B"], ["KEEP291"]],
    [
      "X8",
      "both",
      '<password a="D291A" b="D291B"> <token a="D291C" b="D291D"> KEEP291',
      ["D291A", "D291B", "D291C", "D291D"],
      ["KEEP291"]
    ],
    ["X9", "both", '<password a="D291A" b="D291B"> -> KEEP291', ["D291A", "D291B"], ["KEEP291"]],
    ["X11", "both", '<password a="D291A<" b="D291B"> KEEP291', ["D291A", "D291B"], ["KEEP291"]],
    ["X12", "both", "<password a=D291A b=D291B> KEEP291", ["D291A", "D291B"], ["KEEP291"]],
    ["X17", "both", '<password a="D291A" b="D291B">\n~~~\nKEEP291', ["D291A", "D291B"], ["KEEP291"]],
    ["P1-a", "both", '<password a="D291A" b="D291B">\n</password> KEEP291', ["D291A", "D291B"], ["KEEP291"]],
    [
      "P1-b",
      "both",
      '<password a="D291A" b="D291B"><value>x</value></password> KEEP291',
      ["D291A", "D291B"],
      ["KEEP291"]
    ],
    ["P1-e", "both", '<password a="D291A" b="D291B"> KEEP291', ["D291A", "D291B"], ["KEEP291"]],
    ...(
      [
        ['a="D291A"', ["D291A"]],
        ['a="D291A" b="D291B"', ["D291A", "D291B"]],
        ["a='D291A'\t b='D291B' c=D291C", ["D291A", "D291B", "D291C"]],
        ["a=D291A b=D291B c=D291C d=D291D", ["D291A", "D291B", "D291C", "D291D"]]
      ] as const
    ).flatMap(([attrs, words], i): Case[] => [
      [`direct text ${i + 1}`, "both", `<password ${attrs}>D291E</password> KEEP291`, [...words, "D291E"], ["KEEP291"]],
      [`start tag ${i + 1}`, "both", `<password ${attrs}> KEEP291`, words, ["KEEP291"]]
    ]),
    ["child 1", "both", '<password a="D291A"><value>D291E</value></password> KEEP291', ["D291A", "D291E"], ["KEEP291"]],
    ["attributes 0", "both", '<PassWord a = "D291A"   b = D291B> KEEP291', ["D291A", "D291B"], ["KEEP291"]],
    ["attributes 1", "both", '<PassWord a="D291A"\r\n b="D291B"> KEEP291', ["D291A", "D291B"], ["KEEP291"]],
    ["attributes 2", "both", '<PassWord a="D291A"\t b="D291B>"> KEEP291', ["D291A", "D291B"], ["KEEP291"]],
    [
      "attributes 3",
      "both",
      '<PassWord a="D291A" b="D291B" c="D291C" d="D291D" e="D291E"> KEEP291',
      ["D291A", "D291B", "D291C", "D291D", "D291E"],
      ["KEEP291"]
    ]
  ];
  check(cases);
});

describe("words following label elements", () => {
  const labels = ["password", "token", "key", "secret", "passwd", "passphrase", "pat", "authorization", "bearer"];
  const attributes = [
    ["", []],
    [' a="D291A"', ["D291A"]],
    [' a="D291A" b="D291B"', ["D291A", "D291B"]],
    [' a="D291A" b="D291B" c="D291F"', ["D291A", "D291B", "D291F"]]
  ] as const;
  const contents = ["", "D291D", "\n"];
  for (const label of labels) {
    for (const [attrs, secrets] of attributes) {
      check(
        contents.map((body, index): Case => [
          `separate word after ${label} with ${secrets.length} attributes and content ${index}`,
          "both",
          `<${label}${attrs}>${body}</${label}> D291C KEEP291`,
          body.includes("D291D") ? [...secrets, "D291D"] : secrets,
          ["D291C", "KEEP291"]
        ])
      );
    }
  }
  check([
    [
      "separate word after multiline bearer",
      "both",
      '<bearer a="D291A">D291D\n</bearer> D291C KEEP291',
      ["D291A", "D291D"],
      ["D291C", "KEEP291"]
    ]
  ]);

  for (const [index, body] of ["", "D291D", "<value>D291D</value>"].entries()) {
    const tails = ["D291C", "user:D291C", "=D291C", '"D291C"', "'D291C'", ",D291C", ";D291C"];
    if (body.startsWith("<value>")) tails.push("<item>D291C</item>");
    check(
      tails.map((tail, n): Case => [
        `bearer element ${index} with adjacent value ${n}`,
        tail.startsWith(";") ? "text" : "both",
        `<bearer a="D291A">${body}</bearer>${tail} KEEP291`,
        body ? ["D291A", "D291D", "D291C"] : ["D291A", "D291C"],
        ["KEEP291"]
      ])
    );
  }
});

describe("field and element boundaries", () => {
  check([
    [
      "T1 prefixed field with a following key",
      "text",
      'xauthorization: "Bearer D1A",KEEP1:x KEEP2',
      ["D1A"],
      ["KEEP1", "KEEP2"]
    ],
    ["T2 token field with a following key", "text", 'token: "Bearer D1A",KEEP1:x KEEP2', ["D1A"], ["KEEP1", "KEEP2"]],
    [
      "T3 quoted authorization field and assignment",
      "command",
      '"Authorization":"Bearer D1A",D1B=x KEEP1',
      ["D1A", "D1B"],
      ["KEEP1"]
    ],
    ["T5 attribute with a space", "text", '<password a="D1A D1B"> KEEP1', ["D1A", "D1B"], ["KEEP1"]],
    [
      "T6 self-closing label and following words",
      "both",
      '<password a="D1A" b="D1B"/>KEEP1 KEEP2',
      ["D1A", "D1B"],
      ["KEEP1", "KEEP2"]
    ]
  ]);
});

describe("fields and words following label elements", () => {
  check([
    [
      "H1 multiline attributes and a quoted field",
      "both",
      '<password a="D291A"\n b="D291B">x</password>"Authorization": "D291C" KEEP291',
      ["D291A", "D291B", "D291C"],
      ["KEEP291"]
    ],
    [
      "H2 multiline opening and a quoted field",
      "both",
      '<password a="D291A" b="D291B"\n>x</password>"Authorization": "D291C" KEEP291',
      ["D291A", "D291B", "D291C"],
      ["KEEP291"]
    ],
    [
      "H3 quoted attribute and a following field",
      "both",
      '<password a="D291A" b="D291B>">x</password>"Authorization": "D291C" KEEP291',
      ["D291A", "D291B", "D291C"],
      ["KEEP291"]
    ],
    [
      "H4 multiline attributes and following words",
      "both",
      '<password a="D291A"\n b="D291B">x</password>Basic KEEP291A KEEP291',
      ["D291A", "D291B"],
      ["KEEP291A", "KEEP291"]
    ],
    [
      "H5 quoted attribute and following words",
      "both",
      '<password a="D291A" b="D291B>">x</password>Basic KEEP291A KEEP291',
      ["D291A", "D291B"],
      ["KEEP291A", "KEEP291"]
    ],
    [
      "H6 three attributes and a following field",
      "both",
      '<token a="D291A"\r\n b="D291B" c="D291E"></token>password D291C KEEP291',
      ["D291A", "D291B", "D291E", "D291C"],
      ["KEEP291"]
    ],
    [
      "H7 three attributes and a quoted field",
      "both",
      '<password a="D291A" b="D291B" c="<D291E">x\n</password>\'token\': \'D291C\' KEEP291',
      ["D291A", "D291B", "D291E", "D291C"],
      ["KEEP291"]
    ]
  ]);
});
