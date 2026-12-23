# go-ftw subset results

Generated from GitHub Actions run
[51418083072](https://github.com/saeedzarbi/waf-steward/actions/runs/51418083072)
on commit `aafa884`.

This is not full CRS regression coverage.

## Pins

- go-ftw: `2.8.0`
- CRS tag: `v4.25.3`
- CRS commit: `4e35c7cbd92487a2c98d5dda0ed8178965f24775`
- Include expression: `9411(00|10)|942100`
- Destination: `http://127.0.0.1:18084`
- Engine mode: DetectionOnly with CRS test markers

## Measured counts

- Fixture files found under the CRS regression tree: 320
- Tests executed: 35
- Passed: 35
- Failed: 0
- Skipped: 5136
- Marker probe: observed on `/status/200`

The include expression selected rules `941100`, `941110` and `942100`. All
other CRS regression tests were skipped by go-ftw. Raw error logs are not
committed.
