# go-ftw subset results

Generated from GitHub Actions run
[51425378797](https://github.com/saeedzarbi/waf-steward/actions/runs/51425378797)
on commit `8f65273`.

This is not full CRS regression coverage. Skipped tests did not pass.

## Pins

- go-ftw: `2.8.0`
- Archive SHA-256: `05c764379ffe0d3ea9319b7123534720c101ced282696dfa1e385aedbe8782bd`
- CRS tag: `v4.25.3`
- CRS commit: `4e35c7cbd92487a2c98d5dda0ed8178965f24775`
- Include expression: `9411(00|10|60)|942(100|190)|9301(00|10)|932160`
- Destination: `http://127.0.0.1:18084`
- Engine mode: DetectionOnly with CRS test markers
- Image: `owasp/modsecurity-crs:4.25.3-nginx-alpine-202612220412-lts@sha256:a382a12313fd81319d83d15450288828a21ef62bfd5247d44a9f9d622a7f1c44`

## Measured counts

| Category | Count |
|---|---|
| Fixture files discovered | 320 |
| Tests discovered | 5171 |
| Selected by include expression | 164 |
| Executed | 164 |
| Passed | 164 |
| Failed | 0 |
| Skipped by intentional include filter | 5007 |
| Ignored | 0 |
| Skipped for infrastructure reasons | 0 |

Marker probe: observed on `/status/200`. go-ftw return code: 0.

## Executed families

| Rule family | Tests passed |
|---|---|
| 930100 | 5 |
| 930110 | 13 |
| 932160 | 15 |
| 941100 | 7 |
| 941110 | 13 |
| 941160 | 33 |
| 942100 | 15 |
| 942190 | 63 |

## Skip breakdown

All 5007 skipped tests were excluded by the include expression. The largest
skipped CRS rule-id prefixes were:

| Prefix | Skipped tests | Typical family |
|---|---|---|
| 944 | 1185 | Java / application-language rules |
| 942 | 978 | SQL injection rules outside the selected IDs |
| 932 | 974 | Remote command execution rules outside `932160` |
| 933 | 464 | PHP rules |
| 920 | 428 | Protocol enforcement |
| 941 | 243 | XSS rules outside the selected IDs |
| 934 | 241 | Node.js rules |
| 921 | 117 | Protocol attack |
| 930 | 62 | LFI rules outside `930100` and `930110` |

Other skipped prefixes accounted for the remainder. Raw error logs are not
committed.
