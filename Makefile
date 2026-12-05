.PHONY: verify

verify:
	PYTHONPATH=src python -m unittest discover -s tests -v
	PYTHONPATH=src python tests/verify_example.py
	npm --prefix web run build
