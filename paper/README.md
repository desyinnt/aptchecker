# Paper

LaTeX source of the APTChecker preprint. The numbers in the results sections aren't typed in by hand:
`make tables` regenerates `generated/` from `../results/`, so the paper always matches the data in this repo.

```bash
make tables   # needs the repo's .venv
make          # main.pdf (tectonic)
make arxiv    # arxiv.tar.gz, ready to upload
```

Before submitting:

1. Put the real author name, affiliation and e-mail in `main.tex` (search for `TODO(authors)`).
2. Make the GitHub repo public, since the paper links to it.
3. Double-check `refs.bib` against the published versions of the cited papers.
4. If the full agent benchmark has been run (`aptchecker bench` + `aptchecker eval`), run `make tables` and
   update the abstract and Section 8, which currently say that evaluation is still to come.

Suggested arXiv category: cs.CR, cross-listed to cs.SE.
