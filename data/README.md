# Benchmark data

88 Solidity contracts, each with one labelled vulnerability (`labels.json`).

| Subset | Contracts | Origin | Label granularity |
|---|---|---|---|
| `swc` | 33 | Test cases of the [SWC Registry](https://swcregistry.io/) (SWC-100 ... SWC-136) | One weakness class per file |
| `cve` | 37 | Real token / game contracts named in public CVE entries (CVE-2018 ... CVE-2021) | Vulnerability type, usually with the affected function |
| `solidifi` | 18 | Contracts from the [SolidiFI benchmark](https://github.com/DependableSystemsLab/SolidiFI-benchmark) (3 base contracts x 6 injected bug types) | Bug type; each file contains many injected instances |

`labels.json` maps a contract id (file name without `.sol`) to:

```json
{
  "label": "Integer Overflow",                 // original label text
  "description": "An integer overflow in the batchTransfer function ...",
  "source": "cve",                             // swc | cve | solidifi
  "reference": "CVE-2018-10299",
  "functions": ["batchTransfer"]               // functions named in the description (may be empty)
}
```

`functions` was extracted automatically from the description (identifiers written as `X function`,
`function X`, `X()`, or quoted) and kept only when the contract defines a function or modifier with
that name. When it is non-empty a finding must be located in one of those functions to count as a
match (see `src/aptchecker/eval/metrics.py`).

## Changes from the 2024 (v1) dataset

The dataset was rebuilt from the original `SCdataset/` folder with these corrections:

* **Label keys fixed.** `buggy_2__td`, `buggy_2__to`, `buggy_2__ue`, `buggy_2__us` (double underscore) did not match
  the file names `buggy_2_td.sol` etc., so four contracts silently had no label.
* **Duplicate removed.** `2021-3006.sol` (CVE-2021-3006, Seal Finance `breed`) was a byte-identical copy of
  `2020-35962.sol` (Loopring); the contract the CVE describes was never collected, so the sample is dropped.
* **Orphan labels dropped.** `2018-12025`, `2018-14086` and `2018-14088` had labels but no contract file.
* Trailing whitespace in labels (`"Reentrancy "`) removed; empty descriptions replaced by the label.

## Known limitations

* `SWC-131.sol` and `SWC-133-1.sol` import files (`base.sol`, `ECDSA.sol`) that are not part of the benchmark,
  so they cannot be compiled and static analyzers fail on them; LLM agents can still read them.
* SolidiFI files contain dozens of injected bugs of one type; matching is by bug type only.
* Contracts may contain real vulnerabilities other than the labelled one, so "findings that do not match the
  label" are not necessarily false positives. The benchmark measures recall of the labelled issue and how
  highly it is ranked, not precision.

## Licences

The contracts are third-party code and remain under their original terms: the SWC Registry test cases and the
SolidiFI benchmark are published on GitHub by their authors, and the CVE contracts are verified source code
published on Etherscan. They are redistributed here unchanged for research purposes; check the original
sources before reusing them for anything else.
