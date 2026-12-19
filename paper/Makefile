# make          build main.pdf (needs tectonic: brew install tectonic)
# make tables   regenerate generated/*.tex from ../results
# make arxiv    arxiv.tar.gz with the sources + main.bbl (arXiv doesn't run BibTeX)

REPO   ?= ..
# PYTHON is relative to REPO (the recipe cd-s there first)
PYTHON ?= .venv/bin/python

.PHONY: all tables arxiv clean

all: main.pdf

main.pdf: main.tex refs.bib *.tex generated/*.tex
	tectonic -k main.tex

tables:
	cd "$(REPO)" && $(PYTHON) scripts/make_tables.py --paper "$(CURDIR)"

arxiv:
	tectonic -k main.tex
	rm -rf arxiv && mkdir -p arxiv/generated
	cp main.tex refs.bib main.bbl static_discussion.tex legacy_discussion.tex appendix_prompts.tex arxiv/
	cp generated/*.tex arxiv/generated/
	tar -czf arxiv.tar.gz -C arxiv .
	rm -rf arxiv
	@echo "arxiv.tar.gz is ready"

clean:
	rm -rf arxiv arxiv.tar.gz main.aux main.log main.out main.bbl main.blg main.xdv
