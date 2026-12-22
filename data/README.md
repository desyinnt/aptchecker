# Data

88 Solidity contracts, one labelled bug each. Labels are in `labels.json`.

| Subset | Count | Where from |
|---|---|---|
| `swc` | 33 | test cases from the [SWC Registry](https://swcregistry.io/) (SWC-100 to SWC-136) |
| `cve` | 37 | real tokens and games that got a CVE between 2018 and 2021 |
| `solidifi` | 18 | [SolidiFI](https://github.com/DependableSystemsLab/SolidiFI-benchmark): 3 contracts x 6 injected bug types, many copies of the bug per file |

An entry in `labels.json` looks like this:

```json
"2018-10299": {
  "label": "Integer Overflow",
  "description": "An integer overflow in the batchTransfer function ...",
  "source": "cve",
  "reference": "CVE-2018-10299",
  "functions": ["batchTransfer"]
}
```

`functions` is pulled out of the description automatically (things like "the X function", `X()`, or a
quoted name) and only kept if the contract really has a function or modifier by that name. If it's set,
a finding has to be in one of those functions to count.

## What I fixed compared to the old (2024) dataset

- Four SolidiFI labels were keyed `buggy_2__td` etc. (double underscore) while the files are
  `buggy_2_td.sol`, so those four contracts had no label at all.
- `2021-3006.sol` (supposed to be Seal Finance's `breed`, CVE-2021-3006) was byte-for-byte the same file as
  `2020-35962.sol` (Loopring). The real contract was never downloaded, so I dropped it.
- `2018-12025`, `2018-14086` and `2018-14088` had labels but no contract file. Dropped.
- Small stuff: trailing spaces in labels (`"Reentrancy "`), empty descriptions.

## Caveats

- `SWC-131.sol` and `SWC-133-1.sol` import files that were never part of the set (`base.sol`, `ECDSA.sol`),
  so they don't compile and static tools fail on them. The LLM can still read them.
- SolidiFI files have dozens of copies of one bug type, so matching there is by bug type only.
- A contract can have other real bugs besides the labelled one. A finding that doesn't match the label isn't
  automatically a false positive, so treat the numbers as "did it find the known bug, and how high up".

## License

These contracts are other people's code and keep their original terms (SWC Registry and SolidiFI are on
GitHub; the CVE contracts are verified source from Etherscan). They're included for research. The code is
unchanged; in 13 files (`2018-17877`, `buggy_2*`, `buggy_3*`) comments that weren't in English were translated. Check
the original source before reusing them for anything else.
